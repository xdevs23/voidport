use voidport_test_client as support;

use std::io::{Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use support::{
    Fixture, Guest, LoopbackListener, NOBODY_ID, allow_other_options, as_unprivileged, errno,
};
use voidport::mount::{MountOptions, Privileged};
use voidport_proto::frame::{Frame, FrameKind, Parsed};
use voidport_proto::ops::file::{WriteRequest, write_flags};
use voidport_proto::ops::node::{SetattrRequest, setattr_valid};

const PERMISSIONS: u32 = 0o7777;

const BOTH_BITS: u32 = 0o6777;

const LOCKING_SETGID: u32 = 0o6767;

const SPLIT_WRITE: usize = 4 * 1024 * 1024;

const FOREIGN_GROUP: u32 = 65534;

fn mode_of(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{} should stat: {error}", path.display()))
        .permissions()
        .mode()
        & PERMISSIONS
}

fn seed(directory: &Path, name: &str, mode: u32) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, b"0123456789")
        .unwrap_or_else(|error| panic!("{} should be creatable: {error}", path.display()));
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
        .unwrap_or_else(|error| panic!("{} should take a mode: {error}", path.display()));
    assert_eq!(
        mode_of(&path),
        mode,
        "the case starts from the mode it names"
    );
    path
}

struct Arena {
    local: PathBuf,
    mounted: Guest,
}

impl Arena {
    fn new(fixture: &Fixture) -> Self {
        Self {
            local: fixture.directory.directory("local"),
            mounted: fixture.mount_with(
                "mounted",
                &fixture.tcp_url("plain", "/tree"),
                &allow_other_options(),
            ),
        }
    }

    fn compare(&self, name: &str, mode: u32, sequence: impl Fn(&Path)) -> (u32, u32) {
        let run = |directory: &Path, label: &str| {
            let path = seed(directory, &format!("{name}-{label}.bin"), mode);
            sequence(&path);
            mode_of(&path)
        };
        (
            run(&self.local, "local"),
            run(self.mounted.root(), "mounted"),
        )
    }
}

fn agrees(what: &str, (local, mounted): (u32, u32)) {
    assert_eq!(
        mounted, local,
        "{what}: the mount left {mounted:o} where a local directory leaves {local:o}"
    );
}

#[test]
fn a_write_strips_what_a_local_directory_strips() {
    support::preflight();
    let fixture = Fixture::start("privbits-paired-write");
    let arena = Arena::new(&fixture);

    let one_byte = |path: &Path| {
        let path = path.to_path_buf();
        as_unprivileged(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap_or_else(|error| {
                    panic!("{} should be writable by anyone: {error}", path.display())
                });
            file.write_all(b"x").expect("the write lands");
        });
    };

    let both = arena.compare("both", BOTH_BITS, one_byte);
    assert_eq!(
        both.0,
        BOTH_BITS & !0o6000,
        "a local directory clears both bits on a write by an unprivileged caller"
    );
    agrees("a write with group-execute set", both);

    let locking = arena.compare("locking", LOCKING_SETGID, one_byte);
    assert_eq!(
        locking.0,
        LOCKING_SETGID & !0o4000,
        "setgid without group-execute is mandatory locking, and a local directory keeps it"
    );
    agrees("a write without group-execute", locking);

    let split = arena.compare("split", BOTH_BITS, |path| {
        let path = path.to_path_buf();
        as_unprivileged(move || {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("writable");
            file.write_all(&vec![b'x'; SPLIT_WRITE])
                .expect("the split write lands");
        });
    });
    agrees("a write the kernel split", split);
}

#[test]
fn a_truncate_clears_what_a_local_directory_clears() {
    support::preflight();
    let fixture = Fixture::start("privbits-paired-truncate");
    let arena = Arena::new(&fixture);

    let truncate = |path: &Path| {
        let path = path.to_path_buf();
        as_unprivileged(move || {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .expect("writable");
            file.set_len(0).expect("the truncate lands");
        });
    };

    let both = arena.compare("both", BOTH_BITS, truncate);
    assert_eq!(
        both.0,
        BOTH_BITS & !0o6000,
        "a local truncate by an unprivileged caller clears both bits"
    );
    agrees("a truncate with group-execute set", both);

    let locking = arena.compare("locking", LOCKING_SETGID, truncate);
    assert_eq!(
        locking.0,
        LOCKING_SETGID & !0o4000,
        "and leaves the mandatory-locking mark alone"
    );
    agrees("a truncate without group-execute", locking);
}

#[test]
fn an_out_of_group_chmod_arrives_stripped_by_the_guest_kernel() {
    support::preflight();
    let fixture = Fixture::start("privbits-out-of-group");
    let host = fixture.host("tree/grouped.bin");
    std::fs::write(&host, b"grouped").expect("writable");
    std::fs::set_permissions(&host, std::fs::Permissions::from_mode(0o0755))
        .expect("a settable mode");
    rustix::fs::chown(
        &host,
        Some(rustix::process::Uid::from_raw(NOBODY_ID)),
        Some(rustix::process::Gid::from_raw(FOREIGN_GROUP)),
    )
    .expect("the suite runs privileged enough to chown");

    let guest = fixture.mount_with(
        "out-of-group",
        &fixture.tcp_url("plain", "/tree"),
        &allow_other_options(),
    );
    let path = guest.path("grouped.bin");

    let asked = path.clone();
    as_unprivileged(move || {
        std::fs::set_permissions(&asked, std::fs::Permissions::from_mode(0o2755))
            .expect("the owner may chmod its own file");
    });
    assert_eq!(
        mode_of(&path),
        0o0755,
        "the guest kernel dropped setgid before the mode reached the wire, so nothing recorded it"
    );

    let asked = path.clone();
    as_unprivileged(move || {
        std::fs::set_permissions(&asked, std::fs::Permissions::from_mode(0o4755))
            .expect("the owner may chmod its own file");
    });
    assert_eq!(mode_of(&path), 0o4755);
    assert_eq!(
        mode_of(&host),
        0o0755,
        "and the host file behind it never gained the bit"
    );
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Sent {
    Write { flags: u32, len: u32 },
    Setattr { valid: u32, mode: u32 },
}

struct WireCensus {
    listener: LoopbackListener,
    sent: Arc<Mutex<Vec<Sent>>>,
}

impl WireCensus {
    fn start(server: &Path) -> Self {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let recording = Arc::clone(&sent);
        let server = server.to_path_buf();
        let listener = LoopbackListener::start(move |client| {
            let sent = Arc::clone(&recording);
            let server = server.clone();
            Some(move || serve(&client, &server, &sent))
        });
        Self { listener, sent }
    }

    fn url(&self, namespace: &str, subpath: &str) -> String {
        support::tcp_url(self.listener.address(), namespace, subpath)
    }

    fn reset(&self) {
        self.sent.lock().expect("unpoisoned").clear();
    }

    fn taken(&self) -> Vec<Sent> {
        self.sent.lock().expect("unpoisoned").clone()
    }

    fn writes(&self) -> Vec<(u32, u32)> {
        self.taken()
            .into_iter()
            .filter_map(|record| match record {
                Sent::Write { flags, len } => Some((flags, len)),
                Sent::Setattr { .. } => None,
            })
            .collect()
    }

    fn modes(&self) -> Vec<u32> {
        self.taken()
            .into_iter()
            .filter_map(|record| match record {
                Sent::Setattr { valid, mode } if valid & setattr_valid::MODE != 0 => {
                    Some(mode & PERMISSIONS)
                }
                _ => None,
            })
            .collect()
    }
}

fn serve(client: &TcpStream, server: &Path, sent: &Arc<Mutex<Vec<Sent>>>) {
    let Ok(upstream) = UnixStream::connect(server) else {
        let _peer_may_be_gone = client.shutdown(Shutdown::Both);
        return;
    };
    let (Ok(from_client), Ok(to_client)) = (client.try_clone(), client.try_clone()) else {
        return;
    };
    let (Ok(from_server), Ok(to_server)) = (upstream.try_clone(), upstream.try_clone()) else {
        return;
    };
    let requests = {
        let sent = Arc::clone(sent);
        let ends = (client.try_clone(), upstream.try_clone());
        thread::spawn(move || {
            pump(from_client, to_server, |frame| record(frame, &sent));
            if let (Ok(client), Ok(server)) = ends {
                let _client_side_may_be_shut_already = client.shutdown(Shutdown::Both);
                let _server_side_may_be_shut_already = server.shutdown(Shutdown::Both);
            }
        })
    };
    pump(from_server, to_client, |_| {});
    let _client_side_may_be_shut_already = client.shutdown(Shutdown::Both);
    let _server_side_may_be_shut_already = upstream.shutdown(Shutdown::Both);
    if let Err(panic) = requests.join() {
        std::panic::resume_unwind(panic);
    }
}

fn record(frame: &[u8], sent: &Arc<Mutex<Vec<Sent>>>) {
    let Ok(Parsed::Frame(parsed)) = Frame::parse_prefix(frame, &voidport_linux_limits::LIMITS)
    else {
        return;
    };
    if parsed.kind() != FrameKind::Request {
        return;
    }
    let record = if let Ok(write) = parsed.request::<WriteRequest>() {
        Sent::Write {
            flags: write.body().write_flags.get(),
            len: write.body().data_len.get(),
        }
    } else if let Ok(setattr) = parsed.request::<SetattrRequest>() {
        Sent::Setattr {
            valid: setattr.body().valid.get(),
            mode: setattr.body().mode.get(),
        }
    } else {
        return;
    };
    sent.lock().expect("unpoisoned").push(record);
}

fn pump(mut from: impl Read, mut to: impl Write, seen: impl Fn(&[u8])) {
    while let Ok(frame) = support::read_message(&mut from) {
        seen(&frame);
        if to.write_all(&frame).is_err() {
            return;
        }
    }
}

#[test]
fn the_wire_census_finds_the_mark_on_uncached_writes_and_the_kernel_still_strips_its_own() {
    support::preflight();
    let fixture = Fixture::start("privbits-census");
    let census = WireCensus::start(fixture.server.data_unix());
    let mounted = fixture.mount_with(
        "census",
        &census.url("plain", "/tree"),
        &allow_other_options(),
    );

    let path = seed(mounted.root(), "census-uncached.bin", BOTH_BITS);
    let _host_writer = std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.host("tree/census-uncached.bin"))
        .expect("the host writer opens");

    census.reset();
    let asked = path.clone();
    as_unprivileged(move || {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&asked)
            .expect("writable");
        file.write_all(&vec![b'x'; SPLIT_WRITE])
            .expect("the split write lands");
    });
    let split = census.writes();
    assert!(
        split.len() > 1,
        "a {SPLIT_WRITE}-byte write should not fit one frame, but the census saw {split:?}"
    );
    assert_eq!(
        split.len(),
        split
            .iter()
            .filter(|(flags, _)| flags & write_flags::PRIVILEGED_STRIP != 0)
            .count(),
        "every chunk of the split write carries the mark, not just the first: {split:?}"
    );
    assert_eq!(
        split.iter().map(|(_, len)| *len as usize).sum::<usize>(),
        SPLIT_WRITE,
        "and the chunks are the whole write"
    );

    census.reset();
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("writable");
    file.write_all(b"x").expect("the write lands");
    drop(file);
    let privileged = census.writes();
    assert!(!privileged.is_empty(), "the write reached the wire");
    assert!(
        privileged
            .iter()
            .all(|(flags, _)| flags & write_flags::PRIVILEGED_STRIP == 0),
        "a caller holding CAP_FSETID is marked by nobody: {privileged:?}"
    );

    let path = seed(mounted.root(), "census-truncate.bin", BOTH_BITS);
    let _truncate_host_writer = std::fs::OpenOptions::new()
        .write(true)
        .open(fixture.host("tree/census-truncate.bin"))
        .expect("the host writer opens");
    census.reset();
    as_unprivileged(move || {
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("writable")
            .set_len(0)
            .expect("the truncate lands");
    });
    assert!(
        census.modes().contains(&(BOTH_BITS & !0o6000)),
        "a truncate strips through the kernel's own mode change: {:?}",
        census.taken()
    );

    let path = seed(mounted.root(), "census-cached.bin", BOTH_BITS);
    census.reset();
    as_unprivileged(move || {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("writable");
        file.write_all(b"x").expect("the write lands");
    });
    let writes = census.writes();
    assert!(!writes.is_empty(), "the write reached the wire");
    assert!(
        writes
            .iter()
            .all(|(flags, _)| flags & write_flags::PRIVILEGED_STRIP == 0),
        "the kernel does not mark a page-cached write: {writes:?}"
    );
    assert!(
        census.modes().contains(&(BOTH_BITS & !0o6000)),
        "it strips through its own mode change instead, which is the capability nobody \
         negotiated away: {:?}",
        census.taken()
    );
}

#[test]
fn an_opted_out_mount_masks_refuses_and_keeps_the_record() {
    support::preflight();
    let fixture = Fixture::start("privbits-mount-option");
    let presenting = fixture.mount_with(
        "presenting",
        &fixture.tcp_url("plain", "/tree"),
        &allow_other_options(),
    );
    let opted_out = fixture.mount_with(
        "opted-out",
        &fixture.tcp_url("plain", "/tree"),
        &MountOptions {
            privileged_bits: Privileged::Masked,
            ..allow_other_options()
        },
    );

    let seeded = seed(presenting.root(), "option.bin", 0o0644);
    std::fs::set_permissions(&seeded, std::fs::Permissions::from_mode(0o6755))
        .expect("a chmod that sets both bits succeeds");
    assert_eq!(mode_of(&seeded), 0o6755);

    let masked = opted_out.path("option.bin");
    assert_eq!(
        mode_of(&masked),
        0o0755,
        "the opted-out mount shows no privileged bits at all"
    );
    assert_eq!(
        errno(
            &std::fs::set_permissions(&masked, std::fs::Permissions::from_mode(0o4755))
                .expect_err("a mount that shows no bits takes none either")
        ),
        rustix::io::Errno::PERM.raw_os_error()
    );

    let read_back = mode_of(&masked);
    assert_eq!(read_back, 0o0755);
    std::fs::set_permissions(&masked, std::fs::Permissions::from_mode(0o0700))
        .expect("a plain chmod through an opted-out mount still works");
    assert_eq!(mode_of(&masked), 0o0700, "and takes effect");
    assert_eq!(
        mode_of(&seeded),
        0o6700,
        "while the mount that presents them still presents them: masked, never discarded"
    );
    assert_eq!(
        mode_of(&fixture.host("tree/option.bin")),
        0o0700,
        "and the host file behind it never carried a privileged bit"
    );
}
