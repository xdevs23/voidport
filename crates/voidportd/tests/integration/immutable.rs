#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs::{self, OpenOptions};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use rustix::fs::{AtFlags, CWD, OFlags, Timespec, Timestamps, utimensat};
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{ROOT, ShareNotification, WireClient, status};
use voidport_control::{NamespaceName, Reply, Request, Rule, ShareMode};
use voidport_proto::ops::file::open_flags::{KEEP_CACHE, UNCACHED};
use voidport_proto::ops::recall::Grants;
use voidport_test_support::create_directory;

fn layered(label: &str) -> Fixture {
    let fixture = Fixture::start(label);
    let mut control = fixture.server.connect();
    let namespace = NamespaceName::new("plain").expect("a valid namespace name");
    control.apply(&Request::RuleAdd {
        namespace: namespace.clone(),
        rule: Rule::new("/tree/sub", ShareMode::Immutable),
    });
    let sub = fixture.tree("sub");
    control.apply(&Request::RuleAdd {
        namespace,
        rule: Rule::new("/tree/alias", ShareMode::Rw)
            .with_target(sub.to_str().expect("a utf-8 fixture path").to_owned()),
    });
    fixture
}

struct Leasing {
    mount: WireClient,
    route: WireClient,
}

fn leasing(fixture: &Fixture) -> Leasing {
    let mut mount = fixture.server.mount("plain", "/tree");
    let mut route = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    route
        .join(mount.token())
        .map(drop)
        .expect("joins the session");
    route.subscribe().expect("subscribes");
    drop(route.share_snapshot());
    assert_ne!(
        mount.renew().expect("the window renews").0,
        0,
        "the renewal grants the window a lease needs"
    );
    Leasing { mount, route }
}

#[test]
fn an_immutable_file_is_cached_beside_a_host_writer_and_a_writable_one_is_not() {
    let fixture = layered("immutable-layered");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let write = |name: &str| {
        OpenOptions::new()
            .write(true)
            .open(fixture.tree(name))
            .expect("the host writer opens")
    };
    let writers = [write("sub/inner"), write("data.bin")];
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;
    let data = guest.lookup(ROOT, "data.bin").expect("the file").node_id;

    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE, "the guest keeps the pages it reads");
    let (_, flags) = guest
        .open_replying(data, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, UNCACHED, "the host writer blocks the lease");
    assert_eq!(
        guest
            .open(inner, OFlags::RDWR)
            .expect_err("immutable is read-only"),
        status::ROFS
    );
    drop(writers);
}

#[test]
fn an_immutable_entry_grants_its_attributes_and_its_name_without_the_host() {
    let fixture = layered("immutable-grants");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;

    let (inner, names) = guest.lookup_granted(sub, "inner").expect("the file");
    assert_eq!(names, Grants::NAMES | Grants::ATTRIBUTES);
    let (_, attributes) = guest
        .getattr_granted(inner.node_id)
        .expect("the file stats");
    assert_eq!(attributes, Grants::ATTRIBUTES);
}

#[test]
fn a_change_through_a_writable_rule_recalls_the_names_granted_under_an_immutable_one() {
    let fixture = layered("immutable-recalled");
    let Leasing {
        mount: mut guest,
        mut route,
    } = leasing(&fixture);
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let (_, names) = guest.lookup_granted(sub, "inner").expect("the file");
    assert_eq!(names, Grants::NAMES | Grants::ATTRIBUTES);

    let mut writer = fixture.server.mount("plain", "/tree");
    let alias = writer.lookup(ROOT, "alias").expect("the directory").node_id;
    std::thread::scope(|scope| {
        let creating = scope.spawn(|| {
            let (_, created) = writer
                .create(alias, "fresh", OFlags::WRONLY, 0o644)
                .expect("the writable rule creates the file");
            writer.release(created).expect("the handle releases");
        });
        let ShareNotification::Recall {
            node_id,
            recall,
            covers,
        } = route.share_event()
        else {
            panic!("the change recalls the names granted under the immutable directory");
        };
        assert_eq!(node_id, sub);
        assert!(covers.contains(Grants::NAMES));
        assert!(
            !fixture.tree("sub/fresh").exists(),
            "the change waits for the reply to the recall"
        );
        guest.recalled(node_id, recall).expect("the reply is taken");
        creating.join().expect("the create ends");
    });
    assert!(fixture.tree("sub/fresh").exists());
}

#[test]
fn a_missing_lookup_under_an_immutable_rule_grants_names_and_is_recalled_on_create() {
    let fixture = layered("immutable-absence-recalled");
    let Leasing {
        mount: mut guest,
        mut route,
    } = leasing(&fixture);
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let (entry, grants) = guest
        .looked_up(sub, "absent")
        .expect("missing lookup under rule-immutable dir succeeds");
    assert!(entry.is_none());
    assert_eq!(grants, Grants::NAMES);

    let mut writer = fixture.server.mount("plain", "/tree");
    let alias = writer.lookup(ROOT, "alias").expect("the directory").node_id;
    std::thread::scope(|scope| {
        let creating = scope.spawn(|| {
            let (_, created) = writer
                .create(alias, "absent", OFlags::WRONLY, 0o644)
                .expect("the writable rule creates the missing entry");
            writer.release(created).expect("the handle releases");
        });
        let ShareNotification::Recall {
            node_id,
            recall,
            covers,
        } = route.share_event()
        else {
            panic!("creating the missing entry recalls the absence grant");
        };
        assert_eq!(node_id, sub);
        assert!(covers.contains(Grants::NAMES));
        assert!(
            !fixture.tree("sub/absent").exists(),
            "the create waits for the recall reply"
        );
        guest.recalled(node_id, recall).expect("the reply is taken");
        creating.join().expect("the create ends");
    });
    assert!(fixture.tree("sub/absent").exists());
}

#[test]
fn a_rule_change_recalls_the_pages_of_an_immutable_file_and_its_next_lookup_is_fresh() {
    let fixture = layered("immutable-rules-replaced");
    let Leasing {
        mount: mut guest,
        mut route,
    } = leasing(&fixture);
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;
    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the file opens");
    assert_eq!(flags, KEEP_CACHE);

    let mut control = fixture.server.connect();
    control.apply(&Request::RuleRemove {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        path: "/tree/sub".to_owned(),
        r#match: None,
        names_file: None,
    });

    let mut pages_recalled = false;
    while !pages_recalled {
        let (node_id, recall, covers) = match route.share_event() {
            ShareNotification::Recall {
                node_id,
                recall,
                covers,
            } => (node_id, recall, covers),
            ShareNotification::Removed(path) => {
                assert_eq!(path, "/sub", "the removed rule leaves the listing");
                continue;
            }
            other => panic!("the rule change recalls what the guest was shown: {other:?}"),
        };
        guest.recalled(node_id, recall).expect("the reply is taken");
        pages_recalled = node_id == inner && covers.contains(Grants::PAGES);
    }
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let again = guest.lookup(sub, "inner").expect("the file").node_id;
    assert_ne!(again, inner, "the file is no longer immutable");
    let (_, flags) = guest
        .open_replying(again, OFlags::RDONLY)
        .expect("the file opens");
    assert_ne!(flags, KEEP_CACHE, "the pages from before are not kept");
}

#[test]
fn a_file_looked_up_under_an_immutable_rule_and_first_opened_after_a_rule_change_keeps_no_pages() {
    let fixture = layered("immutable-retired-unopened");
    let mut leasing = leasing(&fixture);
    let guest = &mut leasing.mount;
    let sub = guest.lookup(ROOT, "sub").expect("the directory").node_id;
    let inner = guest.lookup(sub, "inner").expect("the file").node_id;

    fixture.server.connect().apply(&Request::RuleRemove {
        namespace: NamespaceName::new("plain").expect("a valid namespace name"),
        path: "/tree/sub".to_owned(),
        r#match: None,
        names_file: None,
    });

    let (_, flags) = guest
        .open_replying(inner, OFlags::RDONLY)
        .expect("the node from before the change opens");
    assert_ne!(
        flags, KEEP_CACHE,
        "no rule keeps the file immutable any more, so nothing would recall its pages"
    );
}

fn set_mtime(path: &Path, sec: i64, nsec: i64) {
    let ts = Timespec {
        tv_sec: sec,
        tv_nsec: nsec,
    };
    utimensat(
        CWD,
        path,
        &Timestamps {
            last_access: ts,
            last_modification: ts,
        },
        AtFlags::SYMLINK_NOFOLLOW,
    )
    .expect("set mtime");
}

fn dedup_replace_with_hardlink(target: &Path, payload: &[u8], mode: u32, mtime: (i64, i64)) {
    let parent = target.parent().expect("target has parent");
    let link_pool = parent.join(".links-dedup");
    fs::write(&link_pool, payload).expect("write dedup link target");
    fs::set_permissions(&link_pool, fs::Permissions::from_mode(mode)).expect("chmod dedup target");
    set_mtime(&link_pool, mtime.0, mtime.1);

    let staged = parent.join(".staged-dedup");
    fs::hard_link(&link_pool, &staged).expect("hardlink dedup target");
    fs::rename(&staged, target).expect("atomically replace target with dedup hardlink");
    fs::remove_file(&link_pool).expect("remove temporary dedup link target");
}

#[test]
fn immutable_evicted_file_rebinds_on_hardlink_dedup_while_non_immutable_returns_estale() {
    const BUDGET: usize = 16;
    const PAYLOAD: &[u8] = b"immutable-dedup-payload-0123456789";
    const MTIME: (i64, i64) = (1_700_000_000, 123_456);

    let fixture = Fixture::start_with("immutable-dedup", "node_descriptor_budget = 16\n");
    let mut control = fixture.server.connect();
    let namespace = NamespaceName::new("plain").expect("valid namespace");
    control.apply(&Request::RuleAdd {
        namespace,
        rule: Rule::new("/tree/sub", ShareMode::Immutable),
    });

    let imm_host = fixture.tree("sub/pkg.so");
    let mut_host = fixture.tree("mutable.so");
    for path in [&imm_host, &mut_host] {
        fs::write(path, PAYLOAD).expect("write target file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).expect("chmod target file");
        set_mtime(path, MTIME.0, MTIME.1);
    }
    let imm_ino_before = fs::metadata(&imm_host).expect("stat imm").ino();
    let mut_ino_before = fs::metadata(&mut_host).expect("stat mut").ino();

    let mut client = fixture.server.mount("plain", "/tree");
    let sub = client.lookup(ROOT, "sub").expect("lookup sub").node_id;
    let imm_node = client.lookup(sub, "pkg.so").expect("lookup imm").node_id;
    let mut_node = client
        .lookup(ROOT, "mutable.so")
        .expect("lookup mut")
        .node_id;
    assert_eq!(
        client.getattr(imm_node).expect("stat imm").size.get(),
        PAYLOAD.len() as u64
    );
    assert_eq!(
        client.getattr(mut_node).expect("stat mut").size.get(),
        PAYLOAD.len() as u64
    );

    let filler_dir = fixture.tree("evict-filler");
    create_directory(&filler_dir);
    for i in 0..(BUDGET * 3) {
        fs::write(filler_dir.join(format!("f-{i:03}")), b"x").expect("write filler");
    }
    let filler = client
        .lookup(ROOT, "evict-filler")
        .expect("lookup filler")
        .node_id;
    for i in 0..(BUDGET * 3) {
        client
            .lookup(filler, &format!("f-{i:03}"))
            .map(drop)
            .expect("lookup filler file");
    }
    let Reply::ServerInfo {
        node_descriptors,
        node_descriptor_budget,
        ..
    } = control.expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected server info");
    };
    assert_eq!(node_descriptor_budget, Some(BUDGET));
    assert!(node_descriptors <= BUDGET);

    dedup_replace_with_hardlink(&imm_host, PAYLOAD, 0o644, MTIME);
    dedup_replace_with_hardlink(&mut_host, PAYLOAD, 0o644, MTIME);
    assert_ne!(
        fs::metadata(&imm_host).expect("stat imm after").ino(),
        imm_ino_before
    );
    assert_ne!(
        fs::metadata(&mut_host).expect("stat mut after").ino(),
        mut_ino_before
    );

    let imm_attr = client
        .getattr(imm_node)
        .expect("immutable evicted node rebinds on hardlink dedup");
    assert_eq!(imm_attr.size.get(), PAYLOAD.len() as u64);
    let imm_handle = client
        .open(imm_node, OFlags::RDONLY)
        .expect("immutable node opens after rebind");
    assert_eq!(
        client
            .read(imm_handle, 0, 128)
            .expect("immutable node reads after rebind"),
        PAYLOAD
    );
    client
        .release(imm_handle)
        .expect("release immutable handle");

    assert_eq!(
        client
            .getattr(mut_node)
            .expect_err("non-immutable evicted node must reject changed inode"),
        status::STALE
    );
    assert_eq!(
        client
            .open(mut_node, OFlags::RDONLY)
            .expect_err("non-immutable evicted node must return ESTALE on open"),
        status::STALE
    );
}
