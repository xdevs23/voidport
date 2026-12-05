//! A listing reads the host directory from the position its cursor names at
//! each request, then the children the rules add, so every page resumes the
//! directory where the cursor of its last entry points, in any order of
//! requests.

#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::collections::BTreeSet;
use std::fs;

use rustix::fs::OFlags;
use support::Dial as _;
use support::fixture::Fixture;
use support::wire::{DirCursor, DirEntry, ROOT, WireClient, status};
use voidport_control::{NamespaceName, Request, Rule, ShareMode};
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_test_support::create_directory;

use crate::data::host_order;

/// The bytes a page needs for `entries` entries with names `name_len` bytes long.
fn room_for(entries: usize, name_len: usize) -> u32 {
    u32::try_from(entries * (size_of::<DirEntryHeader>() + name_len)).expect("a small page")
}

/// Every page from `from` on, each asked for with `size` bytes, until the
/// server says the directory is exhausted.
fn walk(
    client: &mut WireClient,
    directory: u64,
    handle: u64,
    from: DirCursor,
    size: u32,
) -> Vec<DirEntry> {
    let mut cursor = from;
    let mut entries = Vec::new();
    loop {
        let (page, exhausted) = client
            .readdirplus_page(directory, handle, cursor, size)
            .expect("the listing continues");
        assert!(
            exhausted || !page.is_empty(),
            "a page that does not end the directory holds an entry"
        );
        if let Some(last) = page.last() {
            cursor = last.next_cookie;
        }
        entries.extend(page);
        if exhausted {
            return entries;
        }
    }
}

fn names(entries: &[DirEntry]) -> Vec<String> {
    entries.iter().map(DirEntry::name).collect()
}

fn populated(fixture: &Fixture, directory: &str, count: usize) -> std::path::PathBuf {
    let path = fixture.tree(directory);
    create_directory(&path);
    for index in 0..count {
        fs::write(path.join(format!("entry-{index:05}")), b"").expect("writable");
    }
    path
}

#[test]
fn a_large_directory_is_listed_whole_in_host_order_through_pages_of_a_few_entries() {
    let fixture = Fixture::start("listing-large");
    let large = populated(&fixture, "large", 2048);
    let mut client = fixture.server.mount("plain", "/tree");
    let directory = client.lookup(ROOT, "large").expect("resolves").node_id;
    let handle = client.open(directory, OFlags::RDONLY).expect("opens");

    let five_entries = room_for(5, "entry-00000".len());
    let listed = walk(
        &mut client,
        directory,
        handle,
        DirCursor::START,
        five_entries,
    );
    assert_eq!(
        names(&listed),
        host_order(&large),
        "every entry once, in the order of the host"
    );
}

/// The host file system picks the `d_off` of each entry, which on a hashed
/// directory is a large value with no order between entries, so the resumes
/// go back and forth over cursors as `seekdir` does.
#[test]
fn a_listing_resumed_at_any_cursor_it_handed_out_lists_the_rest_of_the_directory() {
    let fixture = Fixture::start("listing-resume");
    let many = populated(&fixture, "many", 48);
    let mut client = fixture.server.mount("plain", "/tree");
    let directory = client.lookup(ROOT, "many").expect("resolves").node_id;
    let handle = client.open(directory, OFlags::RDONLY).expect("opens");

    let whole = walk(&mut client, directory, handle, DirCursor::START, 64 * 1024);
    let expected = host_order(&many);
    assert_eq!(names(&whole), expected);
    let cursors: Vec<DirCursor> = whole.iter().map(|entry| entry.next_cookie).collect();
    assert_eq!(
        cursors.iter().collect::<BTreeSet<_>>().len(),
        cursors.len(),
        "each entry resumes the listing at a cursor of its own"
    );

    let three_entries = room_for(3, "entry-00000".len());
    let resumes = (0..cursors.len()).rev().chain([cursors.len() / 2, 0]);
    for at in resumes {
        let rest = walk(&mut client, directory, handle, cursors[at], three_entries);
        assert_eq!(names(&rest), expected[at + 1..], "after {}", expected[at]);
    }
    assert_eq!(
        names(&walk(
            &mut client,
            directory,
            handle,
            DirCursor::START,
            three_entries
        )),
        expected,
        "the start rewinds"
    );
}

/// In the project namespace the host has `foo`, `bar` and `file.txt`, which
/// literal rules name too, and a `secret` the wildcard hides, while the
/// literal `new` has no host entry and `vendor` is grafted from elsewhere. A
/// host entry a literal rule names is no host entry of the listing: the
/// rule children list it, in the order of their ids, which a namespace
/// published once numbers in name order.
#[test]
fn a_literal_rule_child_is_listed_once_after_the_host_entries_across_pages_of_one_entry() {
    let fixture = Fixture::start("listing-literals");
    let mut client = fixture.server.mount("project", "/project");
    let handle = client.open(ROOT, OFlags::RDONLY).expect("the root opens");

    let one_entry = room_for(1, "file.txt".len());
    let listed = walk(&mut client, ROOT, handle, DirCursor::START, one_entry);
    assert_eq!(names(&listed), ["bar", "file.txt", "foo", "vendor"]);
}

#[test]
fn a_synthesized_directory_lists_its_rule_children_in_name_order_and_resumes_after_each() {
    let fixture = Fixture::start("listing-synthesized");
    let mut client = fixture.server.mount("plain", "/");
    let handle = client.open(ROOT, OFlags::RDONLY).expect("the root opens");
    let one_entry = room_for(1, "readonly".len());

    let (first, exhausted) = client
        .readdirplus_page(ROOT, handle, DirCursor::START, one_entry)
        .expect("the root lists");
    assert_eq!(names(&first), ["readonly"]);
    assert!(!exhausted, "the root has another child");
    let rest = walk(&mut client, ROOT, handle, first[0].next_cookie, one_entry);
    assert_eq!(names(&rest), ["tree"]);
    assert_eq!(
        names(&walk(
            &mut client,
            ROOT,
            handle,
            DirCursor::START,
            one_entry
        )),
        ["readonly", "tree"],
        "the start rewinds"
    );
}

/// A listing resumes after the id of the last rule child it listed, and a
/// child added later takes an id after every other, so adding or removing a
/// rule child mid-listing moves no other one before or past the cursor. The
/// root of `plain` has the rule children `readonly` and `tree`.
#[test]
fn a_rule_child_added_or_removed_mid_listing_never_shifts_skips_or_repeats_another() {
    let fixture = Fixture::start("listing-rules-change");
    let plain = NamespaceName::new("plain").expect("a valid namespace name");
    let mut control = fixture.server.connect();
    let mut client = fixture.server.mount("plain", "/");
    let handle = client.open(ROOT, OFlags::RDONLY).expect("the root opens");
    let one_entry = room_for(1, "readonly".len());
    let after_first_page = |client: &mut WireClient| {
        let (first, exhausted) = client
            .readdirplus_page(ROOT, handle, DirCursor::START, one_entry)
            .expect("the root lists");
        assert_eq!(names(&first), ["readonly"]);
        assert!(!exhausted, "the root has another child");
        first[0].next_cookie
    };

    let cursor = after_first_page(&mut client);
    control.apply(&Request::RuleAdd {
        namespace: plain.clone(),
        rule: Rule::new("/added", ShareMode::Ro)
            .with_target(fixture.graft_root().display().to_string()),
    });
    assert_eq!(
        names(&walk(&mut client, ROOT, handle, cursor, one_entry)),
        ["tree", "added"],
        "a child added before the cursor in name order is listed after the others"
    );

    let cursor = after_first_page(&mut client);
    control.apply(&Request::RuleRemove {
        namespace: plain,
        path: "/readonly".to_owned(),
        r#match: None,
        names_file: None,
    });
    assert_eq!(
        names(&walk(&mut client, ROOT, handle, cursor, one_entry)),
        ["tree", "added"],
        "the removal of the child the cursor is after skips none of the others"
    );
}

#[test]
fn a_cursor_the_server_never_handed_out_for_the_directory_is_refused_as_invalid() {
    let fixture = Fixture::start("listing-invalid-cursor");
    let mut client = fixture.server.mount("plain", "/");
    let root = client.open(ROOT, OFlags::RDONLY).expect("the root opens");
    let tree = client.lookup(ROOT, "tree").expect("resolves").node_id;
    let listing = client.open(tree, OFlags::RDONLY).expect("the graft opens");

    let forged = DirCursor::from_bytes([0xa5; 16]);
    for (directory, handle) in [(ROOT, root), (tree, listing)] {
        assert_eq!(
            client
                .readdirplus(directory, handle, forged, 64 * 1024)
                .expect_err("a forged cursor"),
            status::INVAL
        );
    }

    let host_position = client
        .readdirplus(tree, listing, DirCursor::START, 64 * 1024)
        .expect("the graft lists")
        .first()
        .expect("the graft has a host entry")
        .next_cookie;
    assert_eq!(
        client
            .readdirplus(ROOT, root, host_position, 64 * 1024)
            .expect_err("a synthesized directory has no host position"),
        status::INVAL
    );
}

#[test]
fn an_open_directory_handle_lists_empty_after_host_removal_and_recreation() {
    let fixture = Fixture::start("listing-removed-open-handle");
    let host_dir = fixture.tree("vanish");
    fs::create_dir(&host_dir).expect("creatable");
    let mut client = fixture.server.mount("plain", "/tree");
    let dir_node = client.lookup(ROOT, "vanish").expect("resolves").node_id;
    let handle = client.open(dir_node, OFlags::RDONLY).expect("opens");

    fs::remove_dir(&host_dir).expect("removable");
    fs::create_dir(&host_dir).expect("recreatable");
    fs::write(host_dir.join("impostor"), b"new").expect("writable");

    let (entries, exhausted) = client
        .readdirplus_page(dir_node, handle, DirCursor::START, 64 * 1024)
        .expect("listing an unlinked open directory ends empty without ENOENT");
    assert_eq!(names(&entries), Vec::<String>::new());
    assert!(exhausted);
    client.release(handle).expect("releases");
}
