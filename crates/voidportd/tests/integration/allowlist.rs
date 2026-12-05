#![forbid(unsafe_code)]

use voidport_test_server as support;

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};

use rustix::fs::OFlags;
use support::wire::{DirCursor, DirEntry, ROOT, WireClient, setattr_request, status};
use support::{Dial as _, RunningServer, TempDir, daemon_config};
use voidport_control::{ErrorCode, NamespaceName, Reply, Request, Rule, ShareMode};
use voidport_proto::ops::dir::DirEntryHeader;
use voidport_proto::ops::node::setattr_valid;
use voidport_rules::{PathError, RulePath, TableError};
use voidport_test_support::create_directory;
use voidportd::state::load_document;

use crate::data::host_order;

const BASE_RULE: &str = r#"
[[namespaces.rules]]
path = "/nix/store"
mode = "rw"
target = "vm/nix-store"
"#;

const NAMES_FILE: &str = "closure/store-paths";

fn vm() -> NamespaceName {
    NamespaceName::new("vm").expect("a valid namespace name")
}

fn base_rule() -> Rule {
    Rule::new("/nix/store", ShareMode::Rw).with_target("vm/nix-store")
}

fn state(rules: &str) -> String {
    format!(
        r#"
[[server.listeners]]
transport = "tcp"
addr = "127.0.0.1:0"

[[namespaces]]
name = "vm"

[namespaces.ownership]
mode = "map"
unmapped = "squash"
uid_map = [{{ host = "uid", guest = 0 }}]
gid_map = [{{ host = "gid", guest = 0 }}]
{rules}"#
    )
}

/// A host store, the base directory and, beside the state file, a names file
/// in the form a Nix closure writes, with full paths and bare names mixed.
struct Closure {
    directory: TempDir,
    store: PathBuf,
    base: PathBuf,
}

impl Closure {
    fn new(label: &str) -> Self {
        let directory = TempDir::new(label);
        let store = directory.directory("store");
        create_directory(&store.join("2p8x-glibc"));
        fs::write(store.join("2p8x-glibc/lib.so"), b"library").expect("writable");
        fs::write(store.join("8m1q-bash"), b"bash from the store").expect("writable");
        fs::write(store.join("shared"), b"shared from the store").expect("writable");
        fs::write(store.join("unlisted"), b"never served").expect("writable");
        symlink("/etc", store.join("escape")).expect("writable");

        let base = directory.directory("vm/nix-store");
        fs::write(base.join("shared"), b"shared from the base").expect("writable");
        fs::write(base.join("own"), b"own").expect("writable");

        let prefix = store.display();
        let lines =
            format!("{prefix}/2p8x-glibc\n8m1q-bash\n\n{prefix}/shared\nescape\n{prefix}/absent\n");
        drop(directory.write(NAMES_FILE, &lines));
        Self {
            directory,
            store,
            base,
        }
    }

    fn store_target(&self) -> String {
        self.store.display().to_string()
    }

    /// The allowlist as a person writes it into the state file.
    fn written_allowlist(&self) -> String {
        format!(
            r#"
[[namespaces.rules]]
path = "/nix/store"
mode = "ro"
target = "{}"
names_file = "{NAMES_FILE}"
"#,
            self.store_target()
        )
    }

    fn allowlist(&self, names_file: &str) -> Rule {
        Rule::new("/nix/store", ShareMode::Ro)
            .with_target(self.store_target())
            .with_names_file(names_file)
    }

    fn state_file(&self) -> PathBuf {
        self.directory.join("state.toml")
    }

    fn serve(&self, rules: &str) -> RunningServer {
        fs::write(self.state_file(), state(rules)).expect("writable");
        RunningServer::start(&daemon_config(&self.state_file()), &self.directory)
            .expect("the server starts")
    }

    fn serve_written_allowlist(&self) -> RunningServer {
        self.serve(&format!("{BASE_RULE}{}", self.written_allowlist()))
    }

    fn persisted_rules(&self) -> Vec<Rule> {
        let document = load_document(&self.state_file()).expect("the file parses");
        document
            .namespace(&vm())
            .expect("the namespace is kept")
            .rules
            .clone()
    }
}

fn read_whole(client: &mut WireClient, node: u64) -> Vec<u8> {
    let handle = client.open(node, OFlags::RDONLY).expect("opens to read");
    let data = client.read(handle, 0, 4096).expect("reads");
    client.release(handle).expect("releases");
    data
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn store_mode(closure: &Closure) -> u32 {
    fs::metadata(closure.store.join("8m1q-bash"))
        .expect("in the store")
        .permissions()
        .mode()
}

/// What a session mounted on a `/nix/store` that only the allowlist makes
/// reachable sees: the listed names the host has, read-only, and nothing else.
fn assert_serves_only_the_listed_names(server: &RunningServer) {
    let mut client = server.mount("vm", "/nix/store");
    let bash = client.lookup(ROOT, "8m1q-bash").expect("a listed name");
    assert_eq!(
        read_whole(&mut client, bash.node_id),
        b"bash from the store"
    );
    let glibc = client
        .lookup(ROOT, "2p8x-glibc")
        .expect("a listed directory");
    let library = client
        .lookup(glibc.node_id, "lib.so")
        .expect("the content of a listed directory is served");
    assert_eq!(read_whole(&mut client, library.node_id), b"library");

    for (name, why) in [
        ("own", "an entry only the base had"),
        ("unlisted", "a host entry the names file leaves out"),
        ("absent", "a listed name the host lacks"),
    ] {
        assert_eq!(client.lookup(ROOT, name).expect_err(why), status::NOENT);
    }
    let listed: Vec<String> = client
        .list(ROOT)
        .expect("lists")
        .iter()
        .map(DirEntry::name)
        .collect();
    assert_eq!(
        listed,
        ["2p8x-glibc", "8m1q-bash", "escape", "shared"],
        "the listed names the host has, in name order"
    );

    assert_eq!(
        client
            .create(ROOT, "new", OFlags::RDWR, 0o644)
            .map(|_| ())
            .expect_err("nothing backs an unlisted name"),
        status::ROFS
    );
    assert_eq!(
        client
            .open(bash.node_id, OFlags::RDWR)
            .expect_err("a listed name is read-only"),
        status::ROFS
    );
}

#[test]
fn an_allowlist_alone_serves_its_listed_names_read_only_and_nothing_else() {
    let closure = Closure::new("allowlist-only");
    let server = closure.serve(&closure.written_allowlist());
    assert_serves_only_the_listed_names(&server);

    let mut whole = server.mount("vm", "");
    let nix = whole.lookup(ROOT, "nix").expect("a synthesized parent");
    assert!(nix.is_directory());
    let store = whole
        .lookup(nix.node_id, "store")
        .expect("the allowlist directory");
    assert!(store.is_directory());
    assert!(whole.lookup(store.node_id, "8m1q-bash").is_ok());
}

#[test]
fn removing_the_base_rule_keeps_the_allowlist_serving_its_names() {
    let closure = Closure::new("allowlist-base-removed");
    let server = closure.serve_written_allowlist();
    let mut control = server.connect();
    control.apply(&Request::RuleRemove {
        namespace: vm(),
        path: "/nix/store".to_owned(),
        r#match: None,
        names_file: None,
    });

    let allowlist = closure.allowlist(NAMES_FILE);
    let Reply::Namespace { namespace } = control.expect_ok(&Request::NamespaceShow { name: vm() })
    else {
        panic!("expected a namespace");
    };
    assert_eq!(namespace.rules.as_slice(), std::slice::from_ref(&allowlist));
    assert_eq!(closure.persisted_rules(), [allowlist]);
    assert_serves_only_the_listed_names(&server);
    assert_eq!(
        fs::read(closure.base.join("own")).expect("the base itself is left alone"),
        b"own"
    );
}

#[test]
fn listed_names_are_served_read_only_from_the_host_and_the_rest_from_the_base() {
    let closure = Closure::new("allowlist-serve");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");

    let bash = client.lookup(ROOT, "8m1q-bash").expect("a bare line");
    assert_eq!(
        read_whole(&mut client, bash.node_id),
        b"bash from the store"
    );
    let shared = client.lookup(ROOT, "shared").expect("a full line");
    assert_eq!(
        read_whole(&mut client, shared.node_id),
        b"shared from the store",
        "a listed name is served from the host even where the base has it too"
    );
    let glibc = client.lookup(ROOT, "2p8x-glibc").expect("a full line");
    assert!(glibc.is_directory());
    let library = client
        .lookup(glibc.node_id, "lib.so")
        .expect("the content of a listed directory is served");
    assert_eq!(read_whole(&mut client, library.node_id), b"library");
    let own = client.lookup(ROOT, "own").expect("an unlisted name");
    assert_eq!(read_whole(&mut client, own.node_id), b"own");

    for (name, why) in [
        ("unlisted", "a host entry the names file leaves out"),
        ("absent", "a listed name the host lacks"),
    ] {
        assert_eq!(client.lookup(ROOT, name).expect_err(why), status::NOENT);
    }

    let listed: Vec<String> = client
        .list(ROOT)
        .expect("lists")
        .iter()
        .map(DirEntry::name)
        .collect();
    let mut expected: Vec<String> = host_order(&closure.base)
        .into_iter()
        .filter(|name| name != "shared")
        .collect();
    expected.extend(["2p8x-glibc", "8m1q-bash", "escape", "shared"].map(String::from));
    assert_eq!(
        listed, expected,
        "unlisted base entries in host order, then listed names, each once and none \
         the host lacks"
    );
}

/// Each page holds one entry, so the listing resumes at every cursor it hands
/// out, across the end of the base entries into the listed names.
#[test]
fn an_allowlist_over_a_base_read_one_entry_per_page_lists_each_name_once() {
    let closure = Closure::new("allowlist-paged");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");
    let handle = client.open(ROOT, OFlags::RDONLY).expect("the store opens");
    let one_entry =
        u32::try_from(size_of::<DirEntryHeader>() + "2p8x-glibc".len()).expect("a small page");

    let mut paged = Vec::new();
    let mut cursor = DirCursor::START;
    loop {
        let (page, exhausted) = client
            .readdirplus_page(ROOT, handle, cursor, one_entry)
            .expect("the listing continues");
        assert!(page.len() <= 1, "a page has room for one entry");
        assert!(
            exhausted || !page.is_empty(),
            "a page that is not the last holds an entry"
        );
        if let Some(last) = page.last() {
            cursor = last.next_cookie;
        }
        paged.extend(page.iter().map(DirEntry::name));
        if exhausted {
            break;
        }
    }
    let mut expected: Vec<String> = host_order(&closure.base)
        .into_iter()
        .filter(|name| name != "shared")
        .collect();
    expected.extend(["2p8x-glibc", "8m1q-bash", "escape", "shared"].map(String::from));
    assert_eq!(paged, expected);
}

#[test]
fn attribute_and_truncate_mutations_on_listed_names_are_refused() {
    let closure = Closure::new("allowlist-attr-mutations-refused");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");
    let bash = client.lookup(ROOT, "8m1q-bash").expect("resolves");
    let mode_before = store_mode(&closure);

    let refusals = [
        (
            "open for writing",
            client.open(bash.node_id, OFlags::RDWR).map(|_| ()),
        ),
        (
            "open to truncate",
            client
                .open(bash.node_id, OFlags::RDONLY | OFlags::TRUNC)
                .map(|_| ()),
        ),
        (
            "truncate through setattr",
            client
                .setattr(bash.node_id, setattr_request(setattr_valid::SIZE))
                .map(|_| ()),
        ),
        (
            "chmod through setattr",
            client
                .setattr(bash.node_id, setattr_request(setattr_valid::MODE))
                .map(|_| ()),
        ),
        (
            "setxattr",
            client.setxattr(bash.node_id, "user.voidport", b"set"),
        ),
        (
            "removexattr",
            client.removexattr(bash.node_id, "user.voidport"),
        ),
    ];
    for (operation, outcome) in refusals {
        assert_eq!(outcome, Err(status::ROFS), "{operation}");
    }
    assert_eq!(
        fs::read(closure.store.join("8m1q-bash")).expect("still in the store"),
        b"bash from the store"
    );
    assert_eq!(store_mode(&closure), mode_before, "never chmodded");
}

#[test]
fn every_mutation_naming_a_listed_name_is_refused() {
    let closure = Closure::new("allowlist-mutations-refused");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");
    let glibc = client.lookup(ROOT, "2p8x-glibc").expect("resolves");
    let own = client.lookup(ROOT, "own").expect("resolves");

    let refusals = [
        (
            "create over a listed entry",
            client
                .create(ROOT, "8m1q-bash", OFlags::RDWR, 0o644)
                .map(|_| ()),
        ),
        (
            "create at a listed name the host lacks",
            client
                .create(ROOT, "absent", OFlags::RDWR, 0o644)
                .map(|_| ()),
        ),
        (
            "mkdir at a listed name",
            client.mkdir(ROOT, "absent", 0o755).map(|_| ()),
        ),
        (
            "mknod at a listed name",
            client.mknod(ROOT, "absent", 0o010_644).map(|_| ()),
        ),
        (
            "symlink at a listed name",
            client.symlink(ROOT, "absent", "own").map(|_| ()),
        ),
        (
            "hard link at a listed name",
            client.link(ROOT, own.node_id, "absent").map(|_| ()),
        ),
        ("unlink", client.unlink(ROOT, "8m1q-bash")),
        (
            "unlink a listed name the base has too",
            client.unlink(ROOT, "shared"),
        ),
        ("rmdir", client.rmdir(ROOT, "2p8x-glibc")),
        (
            "rename from a listed name",
            client.rename(ROOT, "8m1q-bash", ROOT, "moved"),
        ),
        (
            "rename onto a listed name",
            client.rename(ROOT, "own", ROOT, "8m1q-bash"),
        ),
        (
            "create inside a listed directory",
            client
                .create(glibc.node_id, "new", OFlags::RDWR, 0o644)
                .map(|_| ()),
        ),
        (
            "unlink inside a listed directory",
            client.unlink(glibc.node_id, "lib.so"),
        ),
    ];
    for (operation, outcome) in refusals {
        assert_eq!(outcome, Err(status::ROFS), "{operation}");
    }
    assert_eq!(
        fs::read(closure.store.join("8m1q-bash")).expect("still in the store"),
        b"bash from the store"
    );
    assert!(exists(&closure.store.join("2p8x-glibc/lib.so")));
    assert_eq!(
        fs::read(closure.base.join("shared")).expect("still in the base"),
        b"shared from the base"
    );
    for name in ["absent", "moved", "new"] {
        assert!(!exists(&closure.base.join(name)), "{name}");
        assert!(!exists(&closure.store.join(name)), "{name}");
    }
}

#[test]
fn mutations_on_unlisted_names_change_only_the_base() {
    let closure = Closure::new("allowlist-mutations-base");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");

    let handle = client
        .create(ROOT, "created", OFlags::RDWR, 0o644)
        .map(|(_, handle)| handle)
        .expect("an unlisted name is writable");
    assert_eq!(client.write(handle, 0, b"new").expect("writes"), 3);
    client.release(handle).expect("releases");
    client
        .rename(ROOT, "created", ROOT, "renamed")
        .expect("renames between unlisted names");
    let made = client
        .mkdir(ROOT, "made", 0o755)
        .expect("makes a directory");
    assert!(made.is_directory());
    client.unlink(ROOT, "own").expect("unlinks");

    assert_eq!(
        fs::read(closure.base.join("renamed")).expect("in the base"),
        b"new"
    );
    assert!(closure.base.join("made").is_dir());
    assert!(!exists(&closure.base.join("own")));
    for name in ["created", "renamed", "made"] {
        assert!(!exists(&closure.store.join(name)), "{name}");
    }
}

#[test]
fn a_listed_symlink_is_presented_as_the_link_and_never_followed() {
    let closure = Closure::new("allowlist-symlink");
    let server = closure.serve_written_allowlist();
    let mut client = server.mount("vm", "/nix/store");

    let link = client.lookup(ROOT, "escape").expect("a listed link");
    assert!(link.is_symlink());
    assert_eq!(client.readlink(link.node_id).expect("readable"), b"/etc");
    assert_eq!(
        client
            .lookup(link.node_id, "passwd")
            .expect_err("not a directory"),
        status::NOTDIR
    );
}

#[test]
fn an_allowlist_is_added_live_persisted_as_its_names_file_and_removed_leaving_the_base() {
    let closure = Closure::new("allowlist-live");
    let server = closure.serve(BASE_RULE);
    let mut control = server.connect();
    let allowlist = closure.allowlist(NAMES_FILE);

    control.apply(&Request::RuleAdd {
        namespace: vm(),
        rule: allowlist.clone(),
    });
    assert_eq!(closure.persisted_rules(), [base_rule(), allowlist.clone()]);
    let text = fs::read_to_string(closure.state_file()).expect("readable");
    assert!(
        !text.contains("8m1q-bash"),
        "the listed names stay in the names file:\n{text}"
    );
    let mut client = server.mount("vm", "/nix/store");
    let bash = client
        .lookup(ROOT, "8m1q-bash")
        .expect("the added allowlist serves its names");
    assert_eq!(
        read_whole(&mut client, bash.node_id),
        b"bash from the store"
    );

    let absolute = closure.directory.join(NAMES_FILE).display().to_string();
    for (why, duplicate) in [
        ("the same rule", allowlist),
        (
            "a second names file on the same directory",
            closure.allowlist(&absolute),
        ),
        (
            "a second allowlist whose names file is absent, which is never read",
            closure.allowlist("closure/absent"),
        ),
    ] {
        let error = control.expect_error(&Request::RuleAdd {
            namespace: vm(),
            rule: duplicate,
        });
        assert_eq!(error.code, ErrorCode::AlreadyExists, "{why}: {error}");
    }

    let unknown = control.expect_error(&Request::RuleRemove {
        namespace: vm(),
        path: "/nix/store".to_owned(),
        r#match: None,
        names_file: Some("closure/other".to_owned()),
    });
    assert_eq!(unknown.code, ErrorCode::NotFound, "{unknown}");
    control.apply(&Request::RuleRemove {
        namespace: vm(),
        path: "/nix/store".to_owned(),
        r#match: None,
        names_file: Some(NAMES_FILE.to_owned()),
    });

    let Reply::Namespace { namespace } = control.expect_ok(&Request::NamespaceShow { name: vm() })
    else {
        panic!("expected a namespace");
    };
    assert_eq!(namespace.rules, [base_rule()]);
    assert_eq!(closure.persisted_rules(), [base_rule()]);
    let mut fresh = server.mount("vm", "/nix/store");
    assert_eq!(
        fresh
            .lookup(ROOT, "8m1q-bash")
            .expect_err("no longer listed, and not in the base"),
        status::NOENT
    );
    let shared = fresh
        .lookup(ROOT, "shared")
        .expect("the base serves its own entry again");
    assert_eq!(
        read_whole(&mut fresh, shared.node_id),
        b"shared from the base"
    );
}

#[test]
fn an_allowlist_that_cannot_be_served_is_refused_and_changes_nothing() {
    let closure = Closure::new("allowlist-refused");
    for (file, lines) in [
        ("closure/outside", "8m1q-bash\n/etc/passwd\n"),
        ("closure/traversal", "../foo\n"),
        ("closure/nested", "a/b\n"),
    ] {
        drop(closure.directory.write(file, lines));
    }
    let server = closure.serve(BASE_RULE);
    let mut control = server.connect();
    let before = fs::read_to_string(closure.state_file()).expect("readable");

    let refusals = [
        (closure.allowlist("closure/absent"), "closure/absent"),
        (closure.allowlist("closure/outside"), "/etc/passwd"),
        (closure.allowlist("closure/traversal"), "../foo"),
        (closure.allowlist("closure/nested"), "a/b"),
        (
            Rule::new("/nix/store", ShareMode::Ro).with_names_file(NAMES_FILE),
            "needs a host target",
        ),
        (closure.allowlist(NAMES_FILE).with_match("*-bash"), "match"),
        (
            Rule::new("/nix/*", ShareMode::Ro)
                .with_target(closure.store_target())
                .with_names_file(NAMES_FILE),
            "/nix/*",
        ),
    ];
    for (rule, named) in refusals {
        let error = control.expect_error(&Request::RuleAdd {
            namespace: vm(),
            rule,
        });
        assert_eq!(error.code, ErrorCode::InvalidConfiguration, "{error}");
        assert!(error.message.contains(named), "{named}: {error}");
    }
    assert_eq!(
        fs::read_to_string(closure.state_file()).expect("readable"),
        before
    );
    assert_eq!(closure.persisted_rules(), [base_rule()]);
}

#[test]
fn a_rule_that_can_be_no_allowlist_is_refused_for_its_defect_before_its_names_file_is_read() {
    let closure = Closure::new("allowlist-refused-unread");
    let server = closure.serve(BASE_RULE);
    let mut control = server.connect();
    let before = fs::read_to_string(closure.state_file()).expect("readable");
    let absent = "closure/absent";
    let invalid_path = |path: &str, source: PathError| TableError::InvalidPath {
        path: path.to_owned(),
        source,
    };

    let refusals = [
        (
            Rule::new("/nix/store", ShareMode::Hidden).with_target(closure.store_target()),
            TableError::HiddenAllowlist {
                path: RulePath::parse_allowlist("/nix/store").expect("a valid allowlist path"),
            },
        ),
        (
            Rule::new("/nix/store", ShareMode::Ro)
                .with_target(closure.store_target())
                .with_match("*-bash"),
            invalid_path("/nix/store", PathError::MatchWithNames),
        ),
        (
            Rule::new("/nix/*", ShareMode::Ro).with_target(closure.store_target()),
            invalid_path("/nix/*", PathError::WildcardWithNames),
        ),
    ];
    for (rule, defect) in refusals {
        let error = control.expect_error(&Request::RuleAdd {
            namespace: vm(),
            rule: rule.with_names_file(absent),
        });
        assert_eq!(error.code, ErrorCode::InvalidConfiguration, "{error}");
        assert!(
            error.message.contains(&defect.to_string()),
            "{defect}: {error}"
        );
        assert!(!error.message.contains(absent), "{defect}: {error}");
    }
    assert_eq!(
        fs::read_to_string(closure.state_file()).expect("readable"),
        before
    );
    assert_eq!(closure.persisted_rules(), [base_rule()]);
}
