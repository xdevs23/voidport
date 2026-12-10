#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{DirCursor, ROOT, WireClient, setattr_request, status};

use crate::removed_names::asking;
use voidport_control::{NamespaceName, NamespaceSpec, Reply, Request, Rule, ShareMode};
use voidport_proto::ops::dir::rename_flags::EXCHANGE as RENAME_EXCHANGE;
use voidport_proto::ops::node::{SetattrRequest, setattr_valid};
use voidport_test_support::{
    ControlClient, ImageFilesystem, create_directory, for_each_filesystem,
};
use zerocopy::byteorder::little_endian::{U32, U64};

const BUDGET: usize = 32;

const BUDGET_SETTING: &str = "node_descriptor_budget = 32\n";

fn budgeted(label: &str) -> Fixture {
    Fixture::start_with(label, BUDGET_SETTING)
}

fn cache(fixture: &Fixture) -> (usize, usize) {
    let Reply::ServerInfo {
        node_descriptors,
        node_descriptor_budget,
        ..
    } = fixture.server.connect().expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected server info");
    };
    (node_descriptors, node_descriptor_budget)
}

fn unnamed_descriptors(fixture: &Fixture) -> usize {
    let Reply::ServerInfo {
        unnamed_node_descriptors,
        ..
    } = fixture.server.connect().expect_ok(&Request::ServerInfo {})
    else {
        panic!("expected server info");
    };
    unnamed_node_descriptors
}

/// The server runs in the process of the test, so `/proc/self/fd` is the
/// descriptor table of the server.
fn descriptors_into(root: &Path) -> usize {
    let Ok(entries) = fs::read_dir("/proc/self/fd") else {
        return 0;
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| fs::read_link(entry.path()).is_ok_and(|target| target.starts_with(root)))
        .count()
}

fn populate(directory: &Path, count: usize) -> Vec<String> {
    create_directory(directory);
    (0..count)
        .map(|index| {
            let name = format!("entry-{index:04}");
            fs::write(directory.join(&name), format!("{index}").as_bytes()).expect("writable");
            name
        })
        .collect()
}

#[test]
fn a_walk_ten_times_the_budget_in_names_completes_without_a_single_error() {
    let fixture = budgeted("walk-budget");
    let names = populate(&fixture.tree("walk"), BUDGET * 10);
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let directory = client.lookup(ROOT, "walk").expect("the directory resolves");
    let before = descriptors_into(fixture.graft_root());

    let mut resolved = Vec::new();
    for (index, name) in names.iter().enumerate() {
        let entry = client
            .lookup(directory.node_id, name)
            .unwrap_or_else(|status| panic!("{name} failed with {status}"));
        if let Err(status) = client.getattr(entry.node_id) {
            panic!("{name} attributes failed with {status}");
        }
        resolved.push(entry.node_id);

        if index % 25 == 0 {
            let (resident, budget) = cache(&fixture);
            assert_eq!(budget, BUDGET);
            assert!(
                resident <= budget,
                "{resident} resident descriptors past a budget of {budget}"
            );
        }
    }

    let (resident, budget) = cache(&fixture);
    assert!(resident <= budget, "{resident} > {budget}");

    let nodes = nodes_held(&fixture);
    assert!(
        nodes > BUDGET * 5,
        "the node table should hold every name walked, not {nodes}"
    );

    let into_tree = descriptors_into(fixture.graft_root());
    assert!(
        into_tree <= before + BUDGET,
        "{into_tree} descriptors into the tree against {before} before the walk and a budget of {BUDGET}"
    );

    for node in &resolved {
        assert!(client.getattr(*node).is_ok(), "node {node} stopped working");
    }
}

#[test]
fn an_evicted_node_answers_metadata_identically_to_a_resident_one() {
    let fixture = budgeted("evict-attr");
    fs::write(fixture.tree("subject"), b"0123456789").expect("writable");
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");

    let subject = client.lookup(ROOT, "subject").expect("resolves");
    let before = client.getattr(subject.node_id).expect("resident");

    let names = populate(&fixture.tree("filler"), BUDGET * 3);
    let filler = client.lookup(ROOT, "filler").expect("resolves");
    for name in &names {
        client
            .lookup(filler.node_id, name)
            .map(drop)
            .expect("resolves");
    }

    let after = client
        .getattr(subject.node_id)
        .expect("re-pins and answers");
    assert_eq!(
        after, before,
        "an evicted node must present exactly what a resident one did"
    );
    assert_eq!(after.size.get(), 10);
}

/// The node with a key whose entry was replaced is retired, so its id is
/// stale and its key is free for the node that the next resolution mints.
/// Otherwise a fresh lookup fails with `ESTALE` forever.
#[test]
fn an_externally_recreated_entry_answers_stale_to_the_old_node_id() {
    let fixture = budgeted("identity");
    fs::write(fixture.tree("victim"), b"original").expect("writable");
    create_directory(&fixture.tree("victim-dir"));
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");

    let file = client.lookup(ROOT, "victim").expect("resolves");
    let directory = client.lookup(ROOT, "victim-dir").expect("resolves");
    evict_everything(&fixture, &mut client, ROOT);

    fs::remove_file(fixture.tree("victim")).expect("removable");
    fs::write(fixture.tree("victim"), b"impostor!").expect("writable");
    fs::remove_dir(fixture.tree("victim-dir")).expect("removable");
    create_directory(&fixture.tree("victim-dir"));

    assert_eq!(
        client.getattr(file.node_id).expect_err("a different file"),
        status::STALE
    );
    assert_eq!(
        client
            .getattr(directory.node_id)
            .expect_err("a different directory"),
        status::STALE,
        "directories record an identity too"
    );
    assert_eq!(
        client.open(file.node_id, OFlags::RDWR).expect_err("stale"),
        status::STALE
    );
    let fresh = client.lookup(ROOT, "victim").expect("the name resolves");
    assert_ne!(fresh.node_id, file.node_id);
    let handle = client.open(fresh.node_id, OFlags::RDWR).expect("opens");
    assert_eq!(
        client.read(handle, 0, 64).expect("reads"),
        b"impostor!".to_vec()
    );

    // A directory is keyed by its namespace path, so the replacement gets the
    // very key of the stale node.
    let fresh_directory = client
        .lookup(ROOT, "victim-dir")
        .expect("the directory's name resolves");
    assert_ne!(fresh_directory.node_id, directory.node_id);
    assert!(client.getattr(fresh_directory.node_id).is_ok());
    assert_eq!(
        client
            .getattr(directory.node_id)
            .expect_err("the retired node names nothing"),
        status::STALE
    );
}

/// ext4 hands `(dev, ino)` straight back on the first recreate, so only the
/// recorded birth time stands between the old node id and the bytes of the
/// impostor. btrfs never reuses an inode number, so there the recreate is a
/// different identity outright. Whichever the host does, the old node id is
/// stale and the name reaches the impostor.
#[test]
fn a_recreate_on_ext4_or_btrfs_never_serves_the_impostor() {
    for_each_filesystem("recreate-identity", |filesystem, image| {
        recreate_never_serves_the_impostor(filesystem, image.root());
    });
}

fn recreate_never_serves_the_impostor(filesystem: ImageFilesystem, root: &Path) {
    let kind = filesystem.name();
    let fixture = Fixture::start_with_graft(&format!("{kind}-identity"), BUDGET_SETTING, root);
    fs::write(root.join("victim"), b"original").expect("writable");
    create_directory(&root.join("victim-dir"));

    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let file = client.lookup(ROOT, "victim").expect("resolves");
    let directory = client.lookup(ROOT, "victim-dir").expect("resolves");
    let recorded = client.getattr(file.node_id).expect("resident");

    evict_everything(&fixture, &mut client, ROOT);

    let host_before = fs::metadata(root.join("victim")).expect("stattable");
    fs::remove_file(root.join("victim")).expect("removable");
    fs::write(root.join("victim"), b"impostor!").expect("writable");
    fs::remove_dir(root.join("victim-dir")).expect("removable");
    create_directory(&root.join("victim-dir"));
    let host_after = fs::metadata(root.join("victim")).expect("stattable");
    let reused = (host_before.dev(), host_before.ino()) == (host_after.dev(), host_after.ino());
    if filesystem == ImageFilesystem::Ext4 {
        assert!(
            reused,
            "ext4 was expected to reuse the inode immediately; without that this test proves nothing"
        );
    }
    println!(
        "{kind}: the recreated file {} the inode number of the removed one",
        if reused { "has" } else { "does not have" }
    );

    assert_eq!(
        client.getattr(file.node_id).expect_err("a different file"),
        status::STALE,
        "{kind}: the old node id served the impostor"
    );
    assert_eq!(
        client
            .getattr(directory.node_id)
            .expect_err("a different directory"),
        status::STALE
    );
    assert_eq!(
        client.open(file.node_id, OFlags::RDWR).expect_err("stale"),
        status::STALE
    );
    assert_eq!(recorded.size.get(), 8, "the original was eight bytes");

    // Where the host reused the inode number, the recreated file has the
    // `(dev, ino)` of the stale node, so its key is occupied and only retiring
    // that node can free it.
    let fresh = client.lookup(ROOT, "victim").expect("the name resolves");
    assert_ne!(fresh.node_id, file.node_id);
    let handle = client.open(fresh.node_id, OFlags::RDWR).expect("opens");
    assert_eq!(
        client.read(handle, 0, 64).expect("reads"),
        b"impostor!".to_vec()
    );
    let attr = client
        .getattr(fresh.node_id)
        .expect("the fresh node answers");
    assert_eq!(
        (
            attr.size.get(),
            u64::from(attr.nlink.get()),
            attr.mode.get()
        ),
        (host_after.len(), host_after.nlink(), host_after.mode()),
        "{kind}: the fresh node reports what the host reports for the recreated file"
    );
    if !reused {
        assert_ne!(
            attr.ino.get(),
            recorded.ino.get(),
            "{kind}: another host inode is another guest inode"
        );
    }
    let fresh_directory = client
        .lookup(ROOT, "victim-dir")
        .expect("the directory's name resolves");
    assert_ne!(fresh_directory.node_id, directory.node_id);
    assert!(client.getattr(fresh_directory.node_id).is_ok());

    assert_eq!(
        client.getattr(file.node_id).expect_err("retired"),
        status::STALE
    );
    assert_eq!(
        client.getattr(directory.node_id).expect_err("retired"),
        status::STALE
    );
}

#[test]
fn an_open_handle_survives_its_nodes_eviction() {
    let fixture = budgeted("handle-survives");
    fs::write(fixture.tree("open-me"), b"0123456789").expect("writable");
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");

    let node = client.lookup(ROOT, "open-me").expect("resolves");
    let handle = client.open(node.node_id, OFlags::RDWR).expect("opens");
    evict_everything(&fixture, &mut client, ROOT);

    assert_eq!(
        client.read(handle, 0, 5).expect("reads through the handle"),
        b"01234".to_vec()
    );
    assert_eq!(client.write(handle, 0, b"ABCDE").expect("writes"), 5);
    assert_eq!(
        client.read(handle, 0, 10).expect("reads"),
        b"ABCDE56789".to_vec()
    );
    fs::remove_file(fixture.tree("open-me")).expect("removable");
    assert_eq!(
        client.read(handle, 0, 5).expect("still reads"),
        b"ABCDE".to_vec()
    );
    client.release(handle).expect("releases");
}

/// Opened by the test before the entry is removed, so the test reads what the
/// host filesystem reports for the removed entry through an open descriptor:
/// the link count of a removed directory differs between ext4 and btrfs.
fn host_descriptor(path: &Path) -> OwnedFd {
    rustix::fs::open(path, OFlags::PATH | OFlags::NOFOLLOW, Mode::empty())
        .expect("the host entry opens")
}

fn host_link_count(descriptor: &OwnedFd) -> u64 {
    rustix::fs::fstat(descriptor).expect("stattable").st_nlink
}

/// A local filesystem completes every call on an open file whose names are all
/// gone, so each call here follows an eviction of the node.
#[test]
fn an_open_file_answers_after_its_last_name_is_removed() {
    let fixture = budgeted("unlinked-open");
    fs::write(fixture.tree("open-me"), b"0123456789").expect("writable");
    let host = host_descriptor(&fixture.tree("open-me"));
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let node = client.lookup(ROOT, "open-me").expect("resolves").node_id;
    let handle = client.open(node, OFlags::RDWR).expect("opens");
    client.unlink(ROOT, "open-me").expect("unlinks");
    let removed = (10, host_link_count(&host));

    evict_everything(&fixture, &mut client, ROOT);
    let attr = client.getattr(node).expect("an fstat succeeds");
    assert_eq!((attr.size.get(), u64::from(attr.nlink.get())), removed);
    evict_everything(&fixture, &mut client, ROOT);
    let attr = client
        .getattr_through(node, handle)
        .expect("a getattr through the handle succeeds");
    assert_eq!((attr.size.get(), u64::from(attr.nlink.get())), removed);
    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(client.read(handle, 0, 10).expect("reads"), b"0123456789");
    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(client.write(handle, 0, b"ABCDE").expect("writes"), 5);
    evict_everything(&fixture, &mut client, ROOT);
    let truncate = SetattrRequest {
        handle: U64::new(handle),
        size: U64::new(5),
        ..setattr_request(setattr_valid::SIZE | setattr_valid::HANDLE)
    };
    let attr = client
        .setattr(node, truncate)
        .expect("an ftruncate succeeds");
    assert_eq!(attr.size.get(), 5);
    evict_everything(&fixture, &mut client, ROOT);
    let fchmod = SetattrRequest {
        mode: U32::new(0o600),
        ..setattr_request(setattr_valid::MODE)
    };
    let attr = client.setattr(node, fchmod).expect("an fchmod succeeds");
    assert_eq!(attr.mode.get() & 0o7777, 0o600);
    assert_eq!(client.read(handle, 0, 10).expect("reads"), b"ABCDE");
    client.release(handle).expect("releases");
}

/// A FIFO has no page cache, so the open handle and the node of the FIFO are
/// the only references to the path descriptor of that node.
#[test]
fn an_open_fifo_has_attributes_after_its_last_name_is_removed_until_it_is_forgotten() {
    let fixture = budgeted("unlinked-fifo");
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let node = client
        .mknod(ROOT, "pipe", 0o010_644)
        .expect("creatable")
        .node_id;
    let host = host_descriptor(&fixture.tree("pipe"));
    let handle = client.open(node, OFlags::RDWR).expect("opens");
    client.unlink(ROOT, "pipe").expect("unlinks");

    evict_everything(&fixture, &mut client, ROOT);
    let attr = client.getattr(node).expect("an fstat succeeds");
    assert_eq!(u64::from(attr.nlink.get()), host_link_count(&host));
    evict_everything(&fixture, &mut client, ROOT);
    let fchmod = SetattrRequest {
        mode: U32::new(0o600),
        ..setattr_request(setattr_valid::MODE)
    };
    let attr = client.setattr(node, fchmod).expect("an fchmod succeeds");
    assert_eq!(attr.mode.get() & 0o7777, 0o600);

    client.release(handle).expect("releases");
    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(node).is_ok(),
        "the guest still references the node"
    );
    client.forget(node, 1);
    assert_eq!(
        client.getattr(node).expect_err("the guest forgot the node"),
        status::STALE
    );
}

#[test]
fn an_open_directory_has_attributes_after_it_is_removed() {
    let fixture = budgeted("removed-open-directory");
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let node = client
        .mkdir(ROOT, "open-dir", 0o755)
        .expect("creatable")
        .node_id;
    let host = host_descriptor(&fixture.tree("open-dir"));
    let handle = client.open(node, OFlags::RDONLY).expect("opens");
    client.rmdir(ROOT, "open-dir").expect("removes");

    evict_everything(&fixture, &mut client, ROOT);
    let attr = client.getattr(node).expect("an fstat succeeds");
    assert_eq!(u64::from(attr.nlink.get()), host_link_count(&host));
    client.release(handle).expect("releases");
}

/// A file and a directory the guest still references, such as a working
/// directory, and the descriptors the test opened before their names were
/// removed.
struct Referenced {
    file: u64,
    directory: u64,
    hosts: [OwnedFd; 2],
}

fn referenced(fixture: &Fixture, client: &mut WireClient) -> Referenced {
    let file = created(client, ROOT, "file");
    let directory = client
        .mkdir(ROOT, "directory", 0o755)
        .expect("creatable")
        .node_id;
    Referenced {
        file,
        directory,
        hosts: [
            host_descriptor(&fixture.tree("file")),
            host_descriptor(&fixture.tree("directory")),
        ],
    }
}

fn remove_through(client: &mut WireClient) {
    client.unlink(ROOT, "file").expect("unlinks");
    client.rmdir(ROOT, "directory").expect("removes");
}

/// Every call follows an eviction of the nodes, as in a local filesystem that
/// completes every call on an inode the kernel still references.
fn assert_usable(fixture: &Fixture, client: &mut WireClient, referenced: &Referenced) {
    let [file_host, directory_host] = &referenced.hosts;
    evict_everything(fixture, client, ROOT);
    let attr = client.getattr(referenced.file).expect("an fstat succeeds");
    assert_eq!(u64::from(attr.nlink.get()), host_link_count(file_host));
    evict_everything(fixture, client, ROOT);
    let fchmod = SetattrRequest {
        mode: U32::new(0o600),
        ..setattr_request(setattr_valid::MODE)
    };
    let attr = client
        .setattr(referenced.file, fchmod)
        .expect("an fchmod succeeds");
    assert_eq!(attr.mode.get() & 0o7777, 0o600);
    evict_everything(fixture, client, ROOT);
    let attr = client
        .getattr(referenced.directory)
        .expect("a stat of the working directory succeeds");
    assert_eq!(u64::from(attr.nlink.get()), host_link_count(directory_host));
    evict_everything(fixture, client, ROOT);
    assert!(
        names(client, referenced.directory).is_empty(),
        "the removed directory lists as empty"
    );
}

#[test]
fn a_referenced_node_is_usable_after_its_names_are_removed_through_the_mount() {
    let fixture = budgeted("removed-referenced");
    let mut client = mounted(&fixture);
    let referenced = referenced(&fixture, &mut client);
    remove_through(&mut client);
    assert_usable(&fixture, &mut client, &referenced);
}

#[test]
fn a_referenced_node_is_usable_after_its_names_are_removed_through_the_mount_while_evicted() {
    let fixture = budgeted("removed-referenced-evicted");
    let mut client = mounted(&fixture);
    let referenced = referenced(&fixture, &mut client);
    evict_everything(&fixture, &mut client, ROOT);
    remove_through(&mut client);
    assert_usable(&fixture, &mut client, &referenced);
}

#[test]
fn a_referenced_node_is_usable_after_a_rename_through_the_mount_replaces_it_while_evicted() {
    let fixture = budgeted("replaced-referenced-evicted");
    let mut client = mounted(&fixture);
    let referenced = referenced(&fixture, &mut client);
    let _replacement = created(&mut client, ROOT, "file-new");
    client
        .mkdir(ROOT, "directory-new", 0o755)
        .map(drop)
        .expect("creatable");
    evict_everything(&fixture, &mut client, ROOT);
    for name in ["file", "directory"] {
        client
            .rename(ROOT, &format!("{name}-new"), ROOT, name)
            .expect("renames over the referenced node");
    }
    assert_usable(&fixture, &mut client, &referenced);
}

/// The entries in `/proc/self/fd` that point to `path` once it is removed.
fn descriptors_of_removed(path: &Path) -> usize {
    let removed = format!("{} (deleted)", path.display());
    fs::read_dir("/proc/self/fd")
        .expect("the descriptor table lists")
        .filter_map(Result::ok)
        .filter(|entry| {
            fs::read_link(entry.path()).is_ok_and(|target| target.as_os_str() == removed.as_str())
        })
        .count()
}

#[test]
fn forgetting_a_removed_node_closes_its_descriptor() {
    let fixture = budgeted("removed-forgotten");
    let mut client = mounted(&fixture);
    let Referenced {
        file,
        directory,
        hosts,
    } = referenced(&fixture, &mut client);
    drop(hosts);
    remove_through(&mut client);
    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(unnamed_descriptors(&fixture), 2);
    for (node, name, left) in [(file, "file", 1), (directory, "directory", 0)] {
        assert!(client.getattr(node).is_ok());
        assert_eq!(descriptors_of_removed(&fixture.tree(name)), 1, "{name}");
        client.forget(node, 1);
        client.fence();
        assert_eq!(descriptors_of_removed(&fixture.tree(name)), 0, "{name}");
        assert_eq!(unnamed_descriptors(&fixture), left, "{name}");
    }
}

/// A guest that lists a directory and removes every entry in it through the
/// mount, as `rm -rf` does, has each removed file open through its node, and
/// nothing else past the budget.
#[test]
fn a_listed_directory_removed_through_the_mount_stays_within_the_budget_and_the_unnamed_count() {
    let fixture = budgeted("removed-listed-bound");
    let names = populate(&fixture.tree("listed"), BUDGET * 3);
    let mut asking = asking(&fixture);
    let directory = asking
        .mount
        .lookup(ROOT, "listed")
        .expect("resolves")
        .node_id;
    let before = descriptors_into(fixture.graft_root());
    let listed = asking.mount.list(directory).expect("the directory lists");
    assert_eq!(listed.len(), names.len());
    for name in &names {
        asking.mount.unlink(directory, name).expect("unlinks");
    }

    let unnamed = unnamed_descriptors(&fixture);
    assert_eq!(unnamed, names.len());
    let into_tree = descriptors_into(fixture.graft_root());
    assert!(
        into_tree <= before + BUDGET + unnamed,
        "{into_tree} descriptors into the tree against {before} before the listing, a budget of {BUDGET} and {unnamed} files without a name"
    );
}

/// A file with a second name, and both entries of an exchange, still have a
/// name afterwards.
#[test]
fn a_removal_that_leaves_the_file_a_name_stores_no_descriptor_outside_the_budget() {
    let fixture = budgeted("removed-named");
    let mut client = mounted(&fixture);
    let linked = created(&mut client, ROOT, "linked");
    client
        .link(ROOT, linked, "second")
        .map(drop)
        .expect("links");
    let left = created(&mut client, ROOT, "left");
    let right = client
        .mkdir(ROOT, "right", 0o755)
        .expect("creatable")
        .node_id;
    evict_everything(&fixture, &mut client, ROOT);
    client.unlink(ROOT, "linked").expect("unlinks");
    client
        .rename_with(ROOT, "left", ROOT, "right", RENAME_EXCHANGE)
        .expect("the entries exchange");

    assert_eq!(unnamed_descriptors(&fixture), 0);
    for node in [linked, left, right] {
        evict_everything(&fixture, &mut client, ROOT);
        assert!(client.getattr(node).is_ok(), "node {node}");
    }
}

/// `rm -rf build && mkdir build` under a shell whose working directory is
/// `build`.
#[test]
fn a_removed_directory_created_again_under_its_name_is_usable_until_it_is_forgotten() {
    let fixture = budgeted("removed-recreated");
    let mut client = mounted(&fixture);
    let removed = client
        .mkdir(ROOT, "directory", 0o755)
        .expect("creatable")
        .node_id;
    let host = host_descriptor(&fixture.tree("directory"));
    client.rmdir(ROOT, "directory").expect("removes");
    let created = client
        .mkdir(ROOT, "directory", 0o755)
        .expect("creatable again")
        .node_id;
    assert_ne!(created, removed);

    evict_everything(&fixture, &mut client, ROOT);
    let attr = client
        .getattr(removed)
        .expect("a stat of the working directory succeeds");
    assert_eq!(u64::from(attr.nlink.get()), host_link_count(&host));
    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        names(&mut client, removed).is_empty(),
        "the removed directory lists as empty"
    );
    let looked_up = client.lookup(ROOT, "directory").expect("resolves").node_id;
    assert_eq!(looked_up, created);

    drop(host);
    assert_eq!(descriptors_of_removed(&fixture.tree("directory")), 1);
    client.forget(removed, 1);
    client.fence();
    assert_eq!(descriptors_of_removed(&fixture.tree("directory")), 0);
}

/// The namespace is built for these tests: the `plain` namespace of the fixture
/// grafts one host directory under two rules, so removing one of them leaves
/// the graft open through the other.
fn grafted_alone(fixture: &Fixture, target: &Path) -> (ControlClient, NamespaceName) {
    let namespace = NamespaceName::new("solo").expect("valid");
    let mut control = fixture.server.connect();
    control.apply(&Request::NamespaceCreate {
        namespace: NamespaceSpec::new(namespace.clone()),
    });
    control.apply(&Request::RuleAdd {
        namespace: namespace.clone(),
        rule: Rule::new("/solo", ShareMode::Rw)
            .with_target(target.to_str().expect("a utf-8 path").to_owned()),
    });
    (control, namespace)
}

fn remove_rule(control: &mut ControlClient, namespace: NamespaceName) {
    control.apply(&Request::RuleRemove {
        namespace,
        path: "/solo".to_owned(),
        r#match: None,
        names_file: None,
    });
}

#[test]
fn a_removed_rule_stales_the_evicted_nodes_beneath_it() {
    let fixture = budgeted("rule-removed");
    let target = fixture.tree("solo");
    drop(populate(&target, 1));
    let (mut control, namespace) = grafted_alone(&fixture, &target);

    let mut client = fixture.server.mount("solo", "/solo");
    let node = client.lookup(ROOT, "entry-0000").expect("resolves");
    assert!(client.getattr(node.node_id).is_ok());

    // Evicted through another session entirely: the budget is server-global, so
    // the churn of one mount takes the slots of the other.
    let mut churn = fixture.server.mount("plain", "/tree");
    evict_everything(&fixture, &mut churn, ROOT);

    remove_rule(&mut control, namespace);

    assert_eq!(
        client
            .getattr(node.node_id)
            .expect_err("the graft it lived under is gone"),
        status::STALE
    );
}

/// A rule change applies to new lookups and opens, and an open handle has the
/// access it was opened with. The FIFO has no page cache, so only its handle
/// has a reference to the path descriptor of its node.
#[test]
fn a_removed_rule_stales_a_node_with_an_open_handle_only_after_its_release() {
    let fixture = budgeted("rule-removed-open");
    let target = fixture.tree("solo");
    create_directory(&target);
    let (mut control, namespace) = grafted_alone(&fixture, &target);

    let mut client = fixture.server.mount("solo", "/solo");
    let node = client
        .mknod(ROOT, "pipe", 0o010_644)
        .expect("creatable")
        .node_id;
    let handle = client.open(node, OFlags::RDWR).expect("opens");
    let mut churn = fixture.server.mount("plain", "/tree");
    evict_everything(&fixture, &mut churn, ROOT);
    remove_rule(&mut control, namespace);

    assert!(
        client.getattr(node).is_ok(),
        "the open handle has the access it was opened with"
    );
    client.release(handle).expect("releases");
    evict_everything(&fixture, &mut churn, ROOT);
    assert_eq!(
        client
            .getattr(node)
            .expect_err("the graft it lived under is gone"),
        status::STALE
    );
}

#[test]
fn a_rename_through_the_mount_never_stales_what_it_moved() {
    let fixture = budgeted("rename-rebind");
    let inside = fixture.tree("movable");
    let names = populate(&inside, 8);
    fs::write(fixture.tree("loose"), b"loose").expect("writable");

    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");

    let directory = client.lookup(ROOT, "movable").expect("resolves");
    let children: Vec<u64> = names
        .iter()
        .map(|name| {
            client
                .lookup(directory.node_id, name)
                .expect("resolves")
                .node_id
        })
        .collect();
    let loose = client.lookup(ROOT, "loose").expect("resolves");

    client
        .rename(ROOT, "movable", ROOT, "moved")
        .expect("the directory renames");
    client
        .rename(ROOT, "loose", ROOT, "relocated")
        .expect("the file renames");

    evict_everything(&fixture, &mut client, ROOT);

    // The rename rewrote the host path of every descendant, which ran through the
    // name that changed.
    assert!(
        client.getattr(directory.node_id).is_ok(),
        "the renamed directory staled"
    );
    assert!(
        client.getattr(loose.node_id).is_ok(),
        "the renamed file staled"
    );
    for (name, child) in names.iter().zip(&children) {
        assert!(
            client.getattr(*child).is_ok(),
            "{name}, a descendant of the renamed directory, staled"
        );
    }
    assert!(fixture.tree("moved").is_dir());
    assert!(fixture.tree("relocated").is_file());
}

/// The node still has the namespace path it was resolved at, so the
/// namespace describes the new entry under the old name of the directory, and
/// only the recorded path of the directory has where the entry ended up.
/// Eviction makes the difference visible: a resident slot uses its descriptor.
#[test]
fn an_entry_created_under_a_renamed_directory_records_where_it_landed() {
    let fixture = budgeted("create-under-renamed");
    create_directory(&fixture.tree("holder"));
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let directory = client.lookup(ROOT, "holder").expect("resolves");

    client
        .rename(ROOT, "holder", ROOT, "holder-moved")
        .expect("the directory renames");
    let made = client
        .mkdir(directory.node_id, "made", 0o755)
        .expect("creates under the renamed directory");
    let (created, handle) = client
        .create(directory.node_id, "file", OFlags::RDWR, 0o644)
        .expect("creates a file under it too");
    client.release(handle).expect("releases");
    assert!(fixture.tree("holder-moved").join("made").is_dir());

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(made.node_id).is_ok(),
        "the created directory recorded the name the namespace shows, not the host's"
    );
    assert!(client.getattr(created.node_id).is_ok());
}

/// The watcher never learns of the move, so what keeps it working is the rename
/// reaching into its table.
#[test]
fn a_rename_through_one_mount_never_stales_another_mounts_nodes() {
    let fixture = budgeted("rename-cross-session");
    let names = populate(&fixture.tree("shared-dir"), 4);
    fs::write(fixture.tree("shared-file"), b"shared").expect("writable");

    let mut mover = fixture.server.mount("plain", "/tree");
    let mut watcher = fixture.server.mount("plain", "/tree");

    let directory = watcher.lookup(ROOT, "shared-dir").expect("resolves");
    let child = watcher
        .lookup(directory.node_id, &names[0])
        .expect("resolves");
    let file = watcher.lookup(ROOT, "shared-file").expect("resolves");

    mover
        .rename(ROOT, "shared-dir", ROOT, "moved-dir")
        .expect("the directory renames");
    mover
        .rename(ROOT, "shared-file", ROOT, "moved-file")
        .expect("the file renames");

    evict_everything(&fixture, &mut mover, ROOT);

    assert!(
        watcher.getattr(file.node_id).is_ok(),
        "another mount's node for the renamed file staled"
    );
    assert!(
        watcher.getattr(directory.node_id).is_ok(),
        "another mount's node for the renamed directory staled"
    );
    assert!(
        watcher.getattr(child.node_id).is_ok(),
        "a descendant held by another mount staled"
    );
}

/// The `plain` namespace grafts the tree twice, read-write at `/tree` and
/// read-only at `/readonly`, so a mount of the whole namespace has two nodes
/// for every directory. The alias must follow the rename and stay read-only.
#[test]
fn a_rename_moves_every_namespace_alias_of_the_entry() {
    let fixture = budgeted("rename-alias");
    let names = populate(&fixture.tree("aliased"), 4);
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/")
        .map(drop)
        .expect("the whole namespace mounts");

    let writable_tree = client.lookup(ROOT, "tree").expect("resolves");
    let readonly_tree = client.lookup(ROOT, "readonly").expect("resolves");
    let writable = client
        .lookup(writable_tree.node_id, "aliased")
        .expect("resolves");
    let readonly = client
        .lookup(readonly_tree.node_id, "aliased")
        .expect("resolves");
    assert_ne!(
        writable.node_id, readonly.node_id,
        "two namespace paths onto one host directory are two nodes"
    );
    let under_alias = client
        .lookup(readonly.node_id, &names[0])
        .expect("resolves");

    client
        .rename(
            writable_tree.node_id,
            "aliased",
            writable_tree.node_id,
            "renamed",
        )
        .expect("the directory renames");
    evict_everything(&fixture, &mut client, writable_tree.node_id);

    assert!(
        client.getattr(writable.node_id).is_ok(),
        "the node the rename went through staled"
    );
    assert!(
        client.getattr(readonly.node_id).is_ok(),
        "the read-only alias of the renamed directory staled"
    );
    assert!(
        client.getattr(under_alias.node_id).is_ok(),
        "a descendant reached through the alias staled"
    );
    assert_eq!(
        client
            .mkdir(readonly.node_id, "forbidden", 0o755)
            .expect_err("a read-only alias stays read-only"),
        status::ROFS
    );
}

fn names(client: &mut WireClient, directory: u64) -> Vec<String> {
    let mut names: Vec<String> = client
        .list(directory)
        .expect("the directory lists")
        .iter()
        .map(support::wire::DirEntry::name)
        .collect();
    names.sort();
    names
}

fn mounted(fixture: &Fixture) -> WireClient {
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    client
}

fn created(client: &mut WireClient, parent: u64, name: &str) -> u64 {
    let (entry, handle) = client
        .create(parent, name, OFlags::RDWR, 0o644)
        .expect("creates");
    client.release(handle).expect("releases");
    entry.node_id
}

/// The order in which a compiler writes its incremental state: a file of the
/// last session is linked into the next one, the copy there is removed and
/// written anew, and the next session is renamed into place. The old session
/// still has the file, and listing it to delete it must work.
#[test]
fn a_file_reopens_through_its_name_left_after_the_other_name_is_removed() {
    let fixture = budgeted("names-left");
    let mut client = mounted(&fixture);
    let old_session = client.mkdir(ROOT, "old", 0o755).expect("creates").node_id;
    let state = created(&mut client, old_session, "state.bin");

    let new_session = client
        .mkdir(ROOT, "working", 0o755)
        .expect("creates")
        .node_id;
    let linked = client.link(new_session, state, "state.bin").expect("links");
    assert_eq!(linked.node_id, state);
    client
        .unlink(new_session, "state.bin")
        .expect("the copy is removed");
    let _rewritten = created(&mut client, new_session, "state.bin");
    client
        .rename(ROOT, "working", ROOT, "new")
        .expect("the session is renamed into place");

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(state).is_ok(),
        "the file failed with ESTALE although its first name still exists"
    );
    assert_eq!(names(&mut client, old_session), ["state.bin"]);
}

/// The order in which a build tool copies an artifact out: the artifact is
/// linked to a second name, looked up again under the first, and a new build
/// is renamed over the first name. The old artifact still exists under the
/// second name.
#[test]
fn a_file_replaced_under_one_name_reopens_through_its_other_name() {
    let fixture = budgeted("names-replaced");
    let mut client = mounted(&fixture);
    let deps = client.mkdir(ROOT, "deps", 0o755).expect("creates").node_id;
    let artifact = created(&mut client, deps, "tool");
    let copied = client.link(ROOT, artifact, "tool").expect("links");
    assert_eq!(copied.node_id, artifact);
    let again = client.lookup(deps, "tool").expect("resolves");
    assert_eq!(again.node_id, artifact);

    let rebuilt = created(&mut client, deps, "tool.tmp");
    client
        .rename(deps, "tool.tmp", deps, "tool")
        .expect("the new build replaces the first name");

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(artifact).is_ok(),
        "the old artifact failed with ESTALE although its second name still exists"
    );
    assert!(client.getattr(rebuilt).is_ok());
    assert!(names(&mut client, ROOT).contains(&"tool".to_owned()));
    assert_eq!(names(&mut client, deps), ["tool"]);
}

/// The host leaves both names in place when one name of a file is renamed over
/// another name of it, so the node records both still. The file is created
/// under a third name that is removed, so its namespace path leads nowhere.
#[test]
fn a_rename_between_two_names_of_one_file_keeps_both_recorded() {
    let fixture = budgeted("names-same-file");
    let mut client = mounted(&fixture);
    let directory = client.mkdir(ROOT, "same", 0o755).expect("creates").node_id;
    let file = created(&mut client, directory, "original");
    for name in ["first", "second"] {
        client.link(directory, file, name).map(drop).expect("links");
    }
    client.unlink(directory, "original").expect("unlinks");
    client
        .rename(directory, "first", directory, "second")
        .expect("the rename succeeds and changes nothing");
    assert_eq!(names(&mut client, directory), ["first", "second"]);
    client.unlink(directory, "second").expect("unlinks");

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(file).is_ok(),
        "the file failed with ESTALE although its first name still exists"
    );
}

/// A file has a name in two directories, and the name in the renamed directory
/// is not the one the session saw last. The rename rewrites that name, and the
/// file reopens through it once its other name is removed.
#[test]
fn a_directory_rename_rewrites_the_second_name_of_a_file_within_it() {
    let fixture = budgeted("names-directory");
    let mut client = mounted(&fixture);
    let moving = client
        .mkdir(ROOT, "moving", 0o755)
        .expect("creates")
        .node_id;
    let staying = client
        .mkdir(ROOT, "staying", 0o755)
        .expect("creates")
        .node_id;
    let file = created(&mut client, staying, "file");
    client
        .link(moving, file, "linked")
        .map(drop)
        .expect("links");
    let again = client.lookup(staying, "file").expect("resolves");
    assert_eq!(again.node_id, file);
    client
        .rename(ROOT, "moving", ROOT, "moved")
        .expect("renames");
    client.unlink(staying, "file").expect("unlinks");

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(file).is_ok(),
        "the file failed with ESTALE although its name in the renamed directory exists"
    );
    assert_eq!(names(&mut client, moving), ["linked"]);
}

/// A file has a name in one of two exchanged directories, and the session saw
/// its other name last. The exchange rewrites that name once, so it leads into
/// the other directory and not back into the first.
#[test]
fn an_exchange_rewrites_the_second_name_of_a_file_once() {
    let fixture = budgeted("names-exchange");
    let mut client = mounted(&fixture);
    let left = client.mkdir(ROOT, "left", 0o755).expect("creates").node_id;
    let _right = client.mkdir(ROOT, "right", 0o755).expect("creates").node_id;
    let file = created(&mut client, ROOT, "file");
    client.link(left, file, "linked").map(drop).expect("links");
    let again = client.lookup(ROOT, "file").expect("resolves");
    assert_eq!(again.node_id, file);
    client
        .rename_with(ROOT, "left", ROOT, "right", RENAME_EXCHANGE)
        .expect("exchanges");
    client.unlink(ROOT, "file").expect("unlinks");

    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(file).is_ok(),
        "the file failed with ESTALE although it exists in the exchanged directory"
    );
    assert_eq!(names(&mut client, left), ["linked"]);
}

/// A listing finds the file of a node it already knows under the name it
/// lists, and records it, as a lookup does. Here the host has replaced every
/// name of the file the session recorded.
#[test]
fn a_listing_records_the_name_at_which_it_found_a_known_file() {
    let fixture = budgeted("names-listed");
    let mut client = mounted(&fixture);
    let directory = client
        .mkdir(ROOT, "listed", 0o755)
        .expect("creates")
        .node_id;
    let file = created(&mut client, directory, "before");
    let listed = fixture.tree("listed");
    fs::hard_link(listed.join("before"), listed.join("after")).expect("linkable");
    fs::remove_file(listed.join("before")).expect("removable");

    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(names(&mut client, directory), ["after"]);
    assert!(client.getattr(file).is_ok());
}

/// The two swaps are one rewrite: a node records whole host paths, so
/// applying the prefix of the first swap and then that of the second would put
/// the entries that just moved straight back.
#[test]
fn an_exchange_moves_both_subtrees_and_carries_neither_back() {
    let fixture = budgeted("rename-exchange");
    let left = fixture.tree("left");
    let right = fixture.tree("right");
    create_directory(&left);
    create_directory(&right);
    fs::write(left.join("child"), b"left-child").expect("writable");
    fs::write(right.join("child"), b"right-child").expect("writable");

    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let left_node = client.lookup(ROOT, "left").expect("resolves");
    let right_node = client.lookup(ROOT, "right").expect("resolves");
    let left_child = client.lookup(left_node.node_id, "child").expect("resolves");
    let right_child = client
        .lookup(right_node.node_id, "child")
        .expect("resolves");

    client
        .rename_with(ROOT, "left", ROOT, "right", RENAME_EXCHANGE)
        .expect("the directories exchange");
    evict_everything(&fixture, &mut client, ROOT);

    assert!(client.getattr(left_node.node_id).is_ok());
    assert!(client.getattr(right_node.node_id).is_ok());
    for (child, contents) in [
        (left_child, b"left-child".as_slice()),
        (right_child, b"right-child".as_slice()),
    ] {
        let handle = client.open(child.node_id, OFlags::RDWR).expect("opens");
        assert_eq!(
            client.read(handle, 0, 64).expect("reads"),
            contents.to_vec(),
            "an exchanged directory's child came back on the other one's file"
        );
        client.release(handle).expect("releases");
    }
    assert_eq!(
        fs::read(fixture.tree("left").join("child")).expect("readable"),
        b"right-child".to_vec()
    );
}

/// The node records both names of the inode, so it reopens by whichever name
/// survived, and it still returns the attributes of the file once its last name
/// is gone.
#[test]
fn a_link_and_an_unlink_leave_the_node_re_pinnable_either_way() {
    let fixture = budgeted("link-unlink");
    fs::write(fixture.tree("subject"), b"subject").expect("writable");
    let mut client = WireClient::unix(fixture.server.data_unix()).expect("unix accepts");
    client
        .hello("plain", "/tree")
        .map(drop)
        .expect("the mount resolves");
    let node = client.lookup(ROOT, "subject").expect("resolves");

    client
        .link(ROOT, node.node_id, "copy")
        .map(drop)
        .expect("links");
    client.unlink(ROOT, "copy").expect("unlinks");
    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(
        client
            .getattr(node.node_id)
            .expect("the original name still names the file")
            .size
            .get(),
        7
    );

    client
        .link(ROOT, node.node_id, "second")
        .map(drop)
        .expect("links");
    client.unlink(ROOT, "subject").expect("unlinks");
    evict_everything(&fixture, &mut client, ROOT);
    assert!(
        client.getattr(node.node_id).is_ok(),
        "the name the guest linked it under is still there"
    );

    let host = host_descriptor(&fixture.tree("second"));
    client.unlink(ROOT, "second").expect("unlinks");
    evict_everything(&fixture, &mut client, ROOT);
    assert_eq!(
        u64::from(
            client
                .getattr(node.node_id)
                .expect("the node still returns the attributes of the file")
                .nlink
                .get()
        ),
        host_link_count(&host)
    );
}

/// Every entry a listing streams counts a lookup, and an entry whose name is
/// gone is not counted. Between two requests on one handle, every descriptor
/// opened by the first is evicted and one listed file is removed on the host,
/// so the second request skips that file and returns the others without
/// reopening them.
#[test]
fn a_listed_file_removed_before_the_listing_is_read_again_leaves_no_node() {
    let fixture = budgeted("listing-loses-a-file");
    let names = populate(&fixture.tree("listed"), 8);
    // A `forget` gets no reply, so the client waits until the server has read the
    // earlier requests of the connection before it reads what the server stored.
    let mut client = fixture.server.mount("plain", "/tree");
    let directory = client.lookup(ROOT, "listed").expect("resolves");
    let handle = client
        .open(directory.node_id, OFlags::RDONLY)
        .expect("opens");

    let listed = client
        .readdirplus(directory.node_id, handle, DirCursor::START, 64 * 1024)
        .expect("the first read lists everything");
    assert_eq!(listed.len(), names.len());
    evict_everything(&fixture, &mut client, ROOT);
    let held = nodes_held(&fixture);

    let removed = listed[listed.len() / 2].name();
    fs::remove_file(fixture.tree("listed").join(&removed)).expect("removable");
    let again = client
        .readdirplus(directory.node_id, handle, DirCursor::START, 64 * 1024)
        .expect("the second request lists what is left");
    let mut expected: Vec<String> = listed.iter().map(support::wire::DirEntry::name).collect();
    expected.retain(|name| *name != removed);
    assert_eq!(
        again
            .iter()
            .map(support::wire::DirEntry::name)
            .collect::<Vec<_>>(),
        expected
    );

    // One `forget` per entry reply of both requests empties them out of the table.
    for entry in listed.iter().chain(&again) {
        client.forget(entry.entry.node_id, 1);
    }
    client.fence();
    assert_eq!(
        nodes_held(&fixture),
        held - listed.len(),
        "the node table does not have a node for a file that is gone"
    );
}

pub(crate) fn nodes_held(fixture: &Fixture) -> usize {
    let Reply::SessionList { sessions } =
        fixture.server.connect().expect_ok(&Request::SessionList {})
    else {
        panic!("expected a session list");
    };
    sessions.iter().map(|session| session.nodes).sum()
}

/// The names come from a directory created fresh per call, so a test can evict
/// more than once. `under` is the node of the grafted host tree: the mount root
/// for a mount of `/tree`, the node of `tree` for the whole namespace.
fn evict_everything(fixture: &Fixture, client: &mut WireClient, under: u64) {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let round = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let label = format!("evict-{round}");
    let names = populate(&fixture.tree(&label), BUDGET * 3);
    let directory = client.lookup(under, &label).expect("resolves");
    for name in &names {
        client
            .lookup(directory.node_id, name)
            .map(drop)
            .expect("resolves");
    }
    let (resident, budget) = cache(fixture);
    assert!(resident <= budget, "{resident} > {budget}");
}

#[test]
fn descriptor_eviction_on_immutable_and_allowlist_mounts_never_returns_estale() {
    let fixture = Fixture::start_with("evict-immutable-allowlist", "node_descriptor_budget = 16\n");
    let imm_dir = fixture.directory.directory("imm-store");
    let allow_dir = fixture.directory.directory("allow-store");
    let count = 48usize;

    let mut names_list = String::new();
    for i in 0..count {
        let name = format!("pkg-{i:04}");
        fs::write(imm_dir.join(&name), format!("imm-data-{i:04}")).expect("write immutable file");
        fs::write(allow_dir.join(&name), format!("allow-data-{i:04}"))
            .expect("write allowlist file");
        names_list.push_str(&name);
        names_list.push('\n');
    }
    fs::write(allow_dir.join("unlisted"), b"hidden").expect("write unlisted file");
    let names_file = fixture.directory.write("closure-names", &names_list);

    let ns = NamespaceName::new("layered").expect("valid namespace");
    let mut control = fixture.server.connect();
    control.apply(&Request::NamespaceCreate {
        namespace: NamespaceSpec::new(ns.clone()),
    });
    control.apply(&Request::RuleAdd {
        namespace: ns.clone(),
        rule: Rule::new("/imm", ShareMode::Immutable).with_target(imm_dir.display().to_string()),
    });
    control.apply(&Request::RuleAdd {
        namespace: ns,
        rule: Rule::new("/allow", ShareMode::Ro)
            .with_target(allow_dir.display().to_string())
            .with_names_file(names_file.display().to_string()),
    });

    std::thread::scope(|scope| {
        let mut workers = Vec::new();
        for worker in 0..4usize {
            let server = &fixture.server;
            workers.push(scope.spawn(move || {
                let (subpath, prefix) = if worker % 2 == 0 {
                    ("/imm", "imm-data")
                } else {
                    ("/allow", "allow-data")
                };
                let mut client = server.mount("layered", subpath);
                let mut nodes = Vec::with_capacity(count);
                for i in 0..count {
                    let name = format!("pkg-{i:04}");
                    let entry = client
                        .lookup(ROOT, &name)
                        .unwrap_or_else(|err| panic!("lookup {subpath}/{name} failed: {err}"));
                    nodes.push((i, entry.node_id));
                }

                for round in 0..3usize {
                    for &(i, node_id) in &nodes {
                        let expected = format!("{prefix}-{i:04}");
                        let attr = client.getattr(node_id).unwrap_or_else(|err| {
                            panic!("round {round} getattr {subpath}/pkg-{i:04} failed: {err}")
                        });
                        assert_eq!(attr.size.get(), expected.len() as u64);

                        let handle = client.open(node_id, OFlags::RDONLY).unwrap_or_else(|err| {
                            panic!("round {round} open {subpath}/pkg-{i:04} failed: {err}")
                        });
                        let bytes = client.read(handle, 0, 128).unwrap_or_else(|err| {
                            panic!("round {round} read {subpath}/pkg-{i:04} failed: {err}")
                        });
                        assert_eq!(bytes, expected.as_bytes());
                        client.release(handle).expect("release handle");
                    }
                }
            }));
        }
        for handle in workers {
            handle.join().expect("worker completed without panic");
        }
    });

    let (resident, budget) = cache(&fixture);
    assert_eq!(budget, 16);
    assert!(resident <= budget, "{resident} > {budget}");
}
