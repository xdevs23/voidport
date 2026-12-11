pub mod daemon;
mod lines;
mod loopback;
pub mod mapping;
mod mount_table;
pub mod namespace;
mod own_namespace;
pub mod relay;
pub mod signal;
pub mod splice;

use std::fs;
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Output};
use std::sync::{Mutex, OnceLock, PoisonError};

use rustix::process::Pid;
use voidport::guardian::Launch;
use voidport::mount::{Mount, MountOptions, Reach, TeardownError};
use voidport::url::MountUrl;
use voidport_control::{Reply, Request, Response, SessionSummary};
use voidport_spawn::{Program, Stream};
use voidport_test_support::{RunningServer, create_directory, daemon_config, open_descriptors};

pub const MAPPED_HOST_ID: u32 = 1234;

pub const MAPPED_GUEST_ID: u32 = 1000;

pub const NOBODY_ID: u32 = 65534;

pub fn preflight() {
    own_namespace::expect_own_namespace();
    if let Err(error) = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/fuse")
    {
        panic!("/dev/fuse is unusable, so nothing can be mounted: {error}");
    }
}

pub use lines::Lines;
pub use loopback::LoopbackListener;
pub use own_namespace::{run_in_own_network_namespace, this_test_binary};
pub use voidport_test_support::vsock::preflight as vsock_preflight;
pub use voidport_test_support::{KilledOnDrop, TempDir, cleanup_failed, kill_and_reap};

pub fn drop_dentry_cache() {
    fs::write("/proc/sys/vm/drop_caches", b"2\n").expect("a prunable dentry cache (needs root)");
}

pub fn dropping_the_dentry_cache(mut condition: impl FnMut() -> bool) -> impl FnMut() -> bool {
    let mut checks = 0_u64;
    move || {
        checks += 1;
        if checks.is_power_of_two() {
            drop_dentry_cache();
        }
        condition()
    }
}

const DETACH: &str = r#"while IFS= read -r directory; do set -- "$@" "$directory"; done
findmnt --list --noheadings --output TARGET | while IFS= read -r target; do
    for directory; do
        case "$target" in "$directory"/*) umount --lazy "$target" ;; esac
    done
done"#;

static DETACHER: OnceLock<Mutex<Child>> = OnceLock::new();

#[must_use]
pub fn detacher() -> Option<Pid> {
    DETACHER
        .get()
        .map(|detacher| Pid::from_child(&detacher.lock().unwrap_or_else(PoisonError::into_inner)))
}

fn detach_mounts_below(directory: &Path) {
    let detacher = DETACHER.get_or_init(|| {
        Mutex::new(
            Program::new("/bin/sh")
                .arg("-c")
                .arg(DETACH)
                .stdin(Stream::Piped)
                .in_new_process_group()
                .spawn()
                .expect("a shell that detaches the mounts of the test"),
        )
    });
    let mut line = directory.as_os_str().as_bytes().to_vec();
    line.push(b'\n');
    detacher
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .stdin
        .as_mut()
        .expect("a piped stdin")
        .write_all(&line)
        .expect("the detacher takes a directory");
}

#[must_use]
pub fn temp_dir_for_mounts(label: &str) -> TempDir {
    let directory = TempDir::new(label);
    detach_mounts_below(directory.path());
    directory
}

#[must_use]
pub fn tcp_url(address: impl std::fmt::Display, namespace: &str, subpath: &str) -> String {
    format!("voidport://{address}/@{namespace}{subpath}")
}

#[derive(Debug)]
pub struct Fixture {
    pub server: RunningServer,
    pub directory: TempDir,
}

impl Fixture {
    #[must_use]
    pub fn start(label: &str) -> Self {
        Self::start_with(label, "")
    }

    #[must_use]
    pub fn start_with(label: &str, extra: &str) -> Self {
        Self::start_over(label, extra, None)
    }

    #[must_use]
    pub fn start_over(label: &str, extra: &str, graft: Option<&Path>) -> Self {
        let directory = temp_dir_for_mounts(label);
        build_tree(directory.path());
        let state = state_file(directory.path(), extra, graft);
        let state_file = directory.write("state.toml", &state);

        let config = daemon_config(&state_file);
        Self {
            server: RunningServer::start(&config, &directory).expect("the server starts"),
            directory,
        }
    }

    #[must_use]
    pub fn host(&self, relative: &str) -> PathBuf {
        self.directory.join(relative)
    }

    #[must_use]
    pub fn tcp_url(&self, namespace: &str, subpath: &str) -> String {
        tcp_url(self.server.data_tcp(), namespace, subpath)
    }

    #[must_use]
    pub fn unix_url(&self, namespace: &str, subpath: &str) -> String {
        let socket = percent_encoding::percent_encode(
            self.server.data_unix().as_os_str().as_bytes(),
            percent_encoding::NON_ALPHANUMERIC,
        );
        format!("voidport+unix://{socket}/@{namespace}{subpath}")
    }

    #[must_use]
    pub fn mount(&self, label: &str, namespace: &str, subpath: &str) -> Guest {
        self.mount_url(label, &self.tcp_url(namespace, subpath))
    }

    #[must_use]
    pub fn mount_url(&self, label: &str, url: &str) -> Guest {
        self.mount_with(label, url, &MountOptions::default())
    }

    #[must_use]
    pub fn mount_with(&self, label: &str, url: &str, options: &MountOptions) -> Guest {
        let mountpoint = self.directory.directory(&format!("mnt-{label}"));
        let parsed = MountUrl::parse(url).unwrap_or_else(|error| panic!("{url}: {error}"));
        let mount = Mount::new(
            &parsed,
            &mountpoint,
            options,
            &guardian(),
            voidport::client::PressuredMemory::with_source(
                voidport::client::Memory::host(),
                std::future::pending(),
            ),
        )
        .unwrap_or_else(|error| {
            panic!(
                "mounting {url} on {} failed: {error:?}",
                mountpoint.display()
            )
        });
        Guest { mount, mountpoint }
    }

    #[must_use]
    pub fn ctl(&self, arguments: &[&str]) -> Output {
        Program::new(ctl_binary())
            .arg("--socket")
            .arg(self.server.socket())
            .args(arguments)
            .stdout(Stream::Piped)
            .stderr(Stream::Piped)
            .spawn()
            .expect("the CLI binary starts")
            .wait_with_output()
            .expect("the CLI binary runs")
    }

    #[must_use]
    pub fn expect_ctl(&self, arguments: &[&str]) -> String {
        let output = self.ctl(arguments);
        assert!(
            output.status.success(),
            "voidport-ctl {arguments:?} failed: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("utf-8 output")
    }

    #[must_use]
    pub fn sessions(&self) -> Vec<SessionSummary> {
        let response = self.control(&Request::SessionList {});
        match response {
            Response::Ok {
                result: Reply::SessionList { sessions },
            } => sessions,
            other => panic!("session-list answered {other:?}"),
        }
    }

    #[must_use]
    pub fn control(&self, request: &Request) -> Response {
        self.server.connect().call(request)
    }

    #[must_use]
    pub fn open_descriptors(&self, path: &Path) -> usize {
        open_descriptors(path)
    }
}

#[derive(Debug)]
pub struct Guest {
    mount: Mount,
    mountpoint: PathBuf,
}

impl Guest {
    #[must_use]
    pub fn adopt(mount: Mount, mountpoint: PathBuf) -> Self {
        Self { mount, mountpoint }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.mountpoint
    }

    #[must_use]
    pub fn path(&self, relative: &str) -> PathBuf {
        self.mountpoint.join(relative)
    }

    #[must_use]
    pub fn client(&self) -> std::sync::Arc<voidport::client::Client> {
        self.mount.client()
    }

    #[must_use]
    pub fn guardian_id(&self) -> Option<u32> {
        self.mount.guardian_id()
    }

    pub fn unmount(&mut self) -> Result<(), TeardownError> {
        self.mount.unmount()
    }

    pub fn unmount_once_unused(&mut self) -> Result<(), TeardownError> {
        let mountpoint = &self.mountpoint;
        self.mount.unmount_once_unused(|| {
            eprintln!(
                "{}: lazily unmounted; waiting for programs to close every file and directory still open on this mount",
                mountpoint.display()
            );
        })
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        if let Err(error) = self.unmount_once_unused() {
            eprintln!(
                "!!! {} is still mounted: {error}",
                self.mountpoint.display()
            );
        }
    }
}

#[must_use]
pub fn guardian() -> Launch {
    Launch {
        program: workspace_binary("voidport"),
        arguments: vec![voidport::defaults::GUARDIAN_COMMAND.into()],
    }
}

#[must_use]
pub fn fuse_client() -> Program<'static> {
    assert_ne!(
        voidport::kernel::availability().ok(),
        Some(voidport::kernel::Availability::Usable),
        "the voidport kernel module is loaded; these tests exercise the FUSE client"
    );
    Program::new(workspace_binary("voidport"))
        .stdout(Stream::Inherit)
        .stderr(Stream::Inherit)
}

#[must_use]
pub fn ctl_binary() -> PathBuf {
    workspace_binary("voidport-ctl")
}

#[must_use]
pub fn daemon_binary() -> PathBuf {
    workspace_binary("voidportd")
}

#[must_use]
pub fn workspace_binary(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let mut directory = exe.parent().expect("the test binary lives somewhere");
    if directory.ends_with("deps") {
        directory = directory.parent().expect("deps lies in a directory");
    }
    let binary = directory.join(name);
    assert!(
        binary.exists(),
        "{} is missing: build the workspace (./check, or cargo test --workspace) so the \
         other crates' binaries exist",
        binary.display()
    );
    binary
}

fn build_tree(root: &Path) {
    let project = root.join("project");
    create_directory(&project);
    make(&project.join("foo"), Kind::Directory, 0o700);
    make(&project.join("bar"), Kind::Directory, 0o700);
    make(&project.join("secret"), Kind::Directory, 0o700);
    fs::write(project.join("secret/key"), b"secret").expect("writable");
    fs::write(project.join("bar/note.txt"), b"read only").expect("writable");
    make(&project.join("file.txt"), Kind::File, 0o600);
    fs::write(project.join("file.txt"), b"worked example").expect("writable");
    make(&project.join("public.txt"), Kind::File, 0o644);
    fs::write(project.join("public.txt"), b"public").expect("writable");

    let external = root.join("external");
    create_directory(&external);
    fs::write(external.join("note"), b"re-targeted").expect("writable");

    let tree = root.join("tree");
    create_directory(&tree.join("sub"));
    fs::write(tree.join("data.bin"), b"0123456789").expect("writable");
    fs::write(tree.join("sub/inner"), b"inner").expect("writable");
    fs::write(tree.join("mapped"), b"mapped").expect("writable");

    create_directory(&root.join("added"));
    fs::write(root.join("added/inside"), b"added").expect("writable");
}

#[derive(Clone, Copy)]
enum Kind {
    File,
    Directory,
}

fn make(path: &Path, kind: Kind, mode: u32) {
    match kind {
        Kind::File => {
            fs::write(path, b"").expect("writable");
        }
        Kind::Directory => create_directory(path),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("a settable mode");
}

fn state_file(root: &Path, extra: &str, graft: Option<&Path>) -> String {
    let socket = root.join("data.sock");
    let image = graft.map_or_else(String::new, |target| {
        format!(
            r#"
[[namespaces]]
name = "image"

[[namespaces.rules]]
path = "/fs"
mode = "rw"
target = "{target}"
"#,
            target = target.display(),
        )
    });
    format!(
        r#"
[server]
{extra}

[[server.listeners]]
transport = "tcp"
addr = "127.0.0.1:0"

[[server.listeners]]
transport = "unix"
path = "{socket}"

[[namespaces]]
name = "project"

[namespaces.ownership]
mode = "map"
unmapped = "squash"
uid_map = [{{ host = "uid", guest = 0 }}, {{ host = {MAPPED_HOST_ID}, guest = {MAPPED_GUEST_ID} }}]
gid_map = [{{ host = "gid", guest = 0 }}, {{ host = {MAPPED_HOST_ID}, guest = {MAPPED_GUEST_ID} }}]

[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "project"

[[namespaces.rules]]
path = "/project/*"
mode = "hidden"

[[namespaces.rules]]
path = "/project/foo"
mode = "rw"

[[namespaces.rules]]
path = "/project/bar"
mode = "ro"

[[namespaces.rules]]
path = "/project/file.txt"
mode = "rw"

[[namespaces.rules]]
path = "/project/public.txt"
mode = "rw"

[[namespaces.rules]]
path = "/project/new"
mode = "rw"

[[namespaces.rules]]
path = "/project/vendor"
mode = "ro"
target = "external"

[[namespaces]]
name = "plain"

[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "tree"

[[namespaces.rules]]
path = "/readonly"
mode = "ro"
target = "tree"

[[namespaces]]
name = "uncached"
direct_io = "always"

[[namespaces.rules]]
path = "/tree"
mode = "rw"
target = "tree"
{image}"#,
        socket = socket.display(),
    )
}

#[must_use]
pub fn mode_string(mode: u32) -> String {
    let mut rendered = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        rendered.push(if bits & 0o4 != 0 { 'r' } else { '-' });
        rendered.push(if bits & 0o2 != 0 { 'w' } else { '-' });
        rendered.push(if bits & 0o1 != 0 { 'x' } else { '-' });
    }
    rendered
}

#[must_use]
pub fn presented_mode(path: &Path) -> String {
    let metadata = fs::symlink_metadata(path)
        .unwrap_or_else(|error| panic!("{} should exist: {error}", path.display()));
    mode_string(metadata.permissions().mode())
}

#[must_use]
pub fn refuses_writes(path: &Path) -> bool {
    let metadata = fs::metadata(path)
        .unwrap_or_else(|error| panic!("{} should exist: {error}", path.display()));
    let probe = if metadata.is_dir() {
        let fresh = path.join("write-probe");
        fs::create_dir(&fresh).and_then(|()| fs::remove_dir(&fresh))
    } else {
        fs::OpenOptions::new().write(true).open(path).map(drop)
    };
    match probe {
        Ok(()) => false,
        Err(error) if errno(&error) == rustix::io::Errno::ROFS.raw_os_error() => true,
        Err(error) => panic!("{} failed the write probe with {error}", path.display()),
    }
}

pub fn as_unprivileged<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    std::thread::spawn(move || {
        rustix::thread::set_thread_res_uid(
            None,
            Some(rustix::process::Uid::from_raw(NOBODY_ID)),
            None,
        )
        .expect("a thread may drop privilege");
        work()
    })
    .join()
    .expect("the unprivileged thread finishes")
}

#[must_use]
pub fn allow_other_options() -> MountOptions {
    MountOptions {
        reach: Reach::EveryUser,
        ..MountOptions::default()
    }
}

#[must_use]
pub fn errno(error: &io::Error) -> i32 {
    error.raw_os_error().unwrap_or_default()
}

pub async fn read(
    client: &voidport::client::Client,
    caller: voidport::client::Caller,
    node_id: u64,
    handle: u64,
    offset: u64,
    size: u32,
) -> Result<Vec<u8>, rustix::io::Errno> {
    let data = voidport::client::Data::new(client.buffer(size as usize).await);
    let origin = voidport::client::Origin::detached(caller);
    let (data, outcome) = client
        .read(
            origin,
            node_id,
            handle,
            offset,
            data,
            voidport_proto::ops::file::ReadInto::Caller,
        )
        .await
        .map_err(|voidport::client::Interrupted| rustix::io::Errno::INTR)?;
    match outcome {
        Ok(voidport::client::Streamed {
            failed: Some(errno),
            ..
        })
        | Err(errno)
            if data.filled().is_empty() =>
        {
            Err(errno)
        }
        _ => Ok(data.filled().to_vec()),
    }
}

pub fn read_message(from: &mut impl io::Read) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0u8; voidport_proto::frame::FRAME_HEADER_LEN];
    from.read_exact(&mut bytes)?;
    let follows = loop {
        let needed = match voidport_proto::frame::Frame::parse_prefix(
            &bytes,
            &voidport_linux_limits::LIMITS,
        )
        .map_err(io::Error::other)?
        {
            voidport_proto::frame::Parsed::Frame(frame) => break frame.follows(),
            voidport_proto::frame::Parsed::Need(needed) => needed,
        };
        let have = bytes.len();
        bytes.resize(needed, 0);
        from.read_exact(&mut bytes[have..])?;
    };
    let mut take = |bytes: &mut Vec<u8>, len: usize| {
        let have = bytes.len();
        bytes.resize(have + len, 0);
        from.read_exact(&mut bytes[have..])
    };
    match follows {
        voidport_proto::message::Follows::Nothing => {}
        voidport_proto::message::Follows::Data(len) => take(&mut bytes, len as usize)?,
        voidport_proto::message::Follows::Pieces(_) => loop {
            take(&mut bytes, voidport_proto::piece::PIECE_LEN_LEN)?;
            let at = bytes.len() - voidport_proto::piece::PIECE_LEN_LEN;
            let word = bytes[at..].try_into().map_err(io::Error::other)?;
            let len = voidport_proto::piece::read_length(&word);
            if len == 0 {
                take(&mut bytes, voidport_proto::piece::CLOSING_LEN)?;
                break;
            }
            take(&mut bytes, len as usize)?;
        },
    }
    Ok(bytes)
}
