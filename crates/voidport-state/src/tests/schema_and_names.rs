// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::io;
use std::num::NonZeroUsize;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use rustix::fs::{CWD, FileType, Mode};
use tempfile::TempDir;
use voidport_control::{
    ANY_CID, ANY_PORT, AuthMode, DEFAULT_SQUASH_ID, HostDirectIo, IdMapping, IdSentinel, Listener,
    NamespaceSpec, OwnershipSpec, PermissionMode, Rule, ShareMode, UnmappedPolicy, XattrRule,
    XattrVerdict,
};
use voidport_linux_limits::LIMITS;
use voidport_proto::limits::Part;
use voidport_rules::{HostTarget, NameError};

use super::{TestResult, ns_name};
use crate::{
    Environment, LoadError, NamesFileError, NamespaceError, ServerChecked, ServerSettings,
    ServerSettingsError, StateDocument, build_namespace, build_rules, load, load_document,
    read_child_names, render_error, validate,
};

#[test]
fn toml_schema_round_trips_and_rejects_unknown_fields() -> TestResult {
    let document = StateDocument {
        server: ServerSettings {
            control_socket: Some(PathBuf::from("/run/voidport/control.sock")),
            node_descriptor_budget: NonZeroUsize::new(256),
            signing_key: Some(PathBuf::from("/etc/voidport/signing.pem")),
            listeners: vec![
                Listener::Tcp {
                    addr: "127.0.0.1:9000".parse()?,
                },
                Listener::Unix {
                    path: PathBuf::from("/run/voidport/data.sock"),
                },
                Listener::Vsock {
                    cid: 3,
                    port: 1024.into(),
                },
                Listener::VhostUser {
                    path: PathBuf::from("/run/voidport/vhost.sock"),
                },
            ],
        },
        namespaces: vec![NamespaceSpec {
            name: ns_name("project")?,
            permission: PermissionMode::Passthrough,
            direct_io: HostDirectIo::Cached,
            auth: AuthMode::None,
            ownership: OwnershipSpec::Map {
                unmapped: UnmappedPolicy::Hide,
                squash_uid: DEFAULT_SQUASH_ID,
                squash_gid: DEFAULT_SQUASH_ID,
                uid_map: vec![IdMapping::new(IdSentinel::Uid, 0)],
                gid_map: vec![IdMapping::new(IdSentinel::Gid, 0)],
            },
            privileged_bits: true,
            metadata: voidport_control::MetadataSpec::default(),
            rules: vec![
                Rule::new("/project", ShareMode::Rw).with_target("project"),
                Rule::new("/project/*", ShareMode::Hidden),
                Rule::new("/project/notes.txt", ShareMode::Ro),
            ],
            xattr: vec![
                XattrRule::new("user.*").with_write(XattrVerdict::Deny),
                XattrRule::new("user.build.id").with_write(XattrVerdict::Allow),
            ],
        }],
    };
    let text = document.to_toml()?;
    assert_eq!(StateDocument::from_toml(&text)?, document);

    for case in [
        "[server.limits]\nmax_nodes = 8\n",
        "[server.limits]\n",
        "[server]\nsocket = \"/tmp/x\"\n",
        "[server]\nnode_descriptor_budget = 0\n",
        "[[namespaces]]\nname = \"p\"\npermisson = \"passthrough\"\n",
    ] {
        assert!(StateDocument::from_toml(case).is_err(), "{case}");
    }
    Ok(())
}

#[test]
fn load_rejects_server_limits_vsock_wildcard_duplicates_and_no_filename() -> TestResult {
    let dir = TempDir::new()?;
    let limits_path = dir.path().join("limits.toml");
    fs::write(&limits_path, "[server.limits]\nmax_nodes = 8\n")?;
    let Err(parse_err) = load_document(&limits_path) else {
        return Err("expected parse error".into());
    };
    assert!(matches!(parse_err, LoadError::Parse { .. }));
    assert!(
        !parse_err.to_string().contains("`limits`"),
        "Display must not duplicate source: {parse_err}"
    );
    assert!(
        render_error(&parse_err).contains("`limits`"),
        "{}",
        render_error(&parse_err)
    );

    let settings = ServerSettings {
        listeners: vec![Listener::vsock(ANY_PORT)],
        ..ServerSettings::default()
    };
    assert_eq!(
        settings.validate(),
        Err(ServerSettingsError::VsockPort {
            cid: ANY_CID,
            port: ANY_PORT,
        })
    );
    assert_eq!(
        ServerSettings {
            listeners: vec![Listener::vsock(0), Listener::vsock(1024)],
            ..ServerSettings::default()
        }
        .validate(),
        Ok(())
    );

    let dup_doc = StateDocument::from_toml(
        "[[namespaces]]\nname = \"dup\"\n[[namespaces]]\nname = \"dup\"\n",
    )?;
    let checked = ServerChecked::check(dup_doc)?;
    let env = Environment::new(1000, 100, dir.path());
    assert!(matches!(
        validate(&checked, &env),
        Err(LoadError::DuplicateNamespace { .. })
    ));
    assert!(matches!(
        load(Path::new("/"), &env),
        Err(LoadError::InvalidPath { .. })
    ));
    Ok(())
}

#[test]
fn load_full_state_normalizes_targets_and_loads_allowlists() -> TestResult {
    let dir = TempDir::new()?;
    fs::create_dir_all(dir.path().join("project"))?;
    let store_path = dir.path().join("store");
    fs::create_dir_all(&store_path)?;
    fs::write(
        dir.path().join("store-paths"),
        format!("{}/glibc\nbash\n\n", store_path.display()),
    )?;
    let state_file = dir.path().join("state.toml");
    fs::write(
        &state_file,
        format!(
            r#"
[[namespaces]]
name = "vm"
[[namespaces.rules]]
path = "/project"
mode = "rw"
target = "./sub/../project"
[[namespaces.rules]]
path = "/nix/store"
mode = "ro"
target = "{}/./"
names_file = "store-paths"
"#,
            store_path.display()
        ),
    )?;

    let env = Environment::for_state_file(&state_file);
    let loaded = load(&state_file, &env)?;
    assert_eq!(loaded.registry.len(), 1);
    let Some(vm) = loaded.registry.get(&ns_name("vm")?) else {
        return Err("missing vm namespace".into());
    };
    assert_eq!(vm.grafts().len(), 2);

    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"not a dir")?;
    let bad_meta_state = dir.path().join("bad-meta.toml");
    fs::write(
        &bad_meta_state,
        format!(
            "[[namespaces]]\nname = \"vm\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{}\"\n",
            blocker.join("vm.db").display()
        ),
    )?;
    assert!(matches!(
        load(&bad_meta_state, &env),
        Err(LoadError::Namespace {
            source: NamespaceError::Metadata(crate::MetadataBackendError::Open { .. }),
            ..
        })
    ));

    let shared_db_state = dir.path().join("shared-db.toml");
    fs::write(
        &shared_db_state,
        r#"
[[namespaces]]
name = "alpha"
[namespaces.metadata]
backend = "sqlite"
path = "meta/shared.db"

[[namespaces]]
name = "beta"
[namespaces.metadata]
backend = "sqlite"
path = "meta/shared.db"
"#,
    )?;
    assert!(matches!(
        load(&shared_db_state, &env),
        Err(LoadError::Namespace {
            source: NamespaceError::Metadata(crate::MetadataBackendError::SharedDatabase { .. }),
            ..
        })
    ));

    let real_meta_dir = dir.path().join("real-meta");
    fs::create_dir_all(&real_meta_dir)?;
    let link_meta_dir = dir.path().join("link-meta");
    std::os::unix::fs::symlink(&real_meta_dir, &link_meta_dir)?;
    let symlink_shared_state = dir.path().join("symlink-shared-db.toml");
    fs::write(
        &symlink_shared_state,
        format!(
            "[[namespaces]]\nname = \"alpha\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{}\"\n\
             [[namespaces]]\nname = \"beta\"\n[namespaces.metadata]\nbackend = \"sqlite\"\npath = \"{}\"\n",
            real_meta_dir.join("sub").join("shared.db").display(),
            link_meta_dir.join("sub").join("shared.db").display(),
        ),
    )?;
    assert!(matches!(
        load(&symlink_shared_state, &env),
        Err(LoadError::Namespace {
            source: NamespaceError::Metadata(crate::MetadataBackendError::SharedDatabase { .. }),
            ..
        })
    ));
    Ok(())
}

#[test]
fn build_rejects_shared_path_exceeding_protocol_bound() -> TestResult {
    let Some(bound) = LIMITS.bound(Part::Path) else {
        return Err("expected path bound".into());
    };
    let too_long = format!("/{}", "a".repeat(bound as usize));
    let env = Environment::new(1000, 100, "/srv");
    let Err(err) = build_rules(
        &[Rule::new(too_long, ShareMode::Rw).with_target("/srv/a")],
        &env,
    ) else {
        return Err("expected SharedPathTooLong".into());
    };
    assert!(matches!(
        err,
        NamespaceError::SharedPathTooLong {
            bound: reported,
            ..
        } if reported == bound
    ));
    Ok(())
}

#[test]
fn names_file_parses_bare_prefixed_crlf_spaces_and_arbitrary_bytes() -> TestResult {
    let dir = TempDir::new()?;
    let target = HostTarget::new("/nix/./store//");
    let file = dir.path().join("paths");
    fs::write(
        &file,
        b"\n/nix/store/glibc\r\nbash\n   \n/nix/store/a\xff\n\r\n",
    )?;
    let names = read_child_names(&file, &target)?;
    let raw: Vec<&[u8]> = names.iter().map(voidport_rules::Name::as_bytes).collect();
    assert_eq!(raw, vec![&b"   "[..], b"a\xff", b"bash", b"glibc"]);
    Ok(())
}

#[test]
fn names_file_rejects_fifo_directory_invalid_names_outside_target_and_long_lines() -> TestResult {
    let dir = TempDir::new()?;
    let target = HostTarget::new("/nix/store");

    let fifo = dir.path().join("fifo");
    rustix::fs::mknodat(CWD, &fifo, FileType::Fifo, Mode::RUSR | Mode::WUSR, 0)?;
    assert!(matches!(
        read_child_names(&fifo, &target),
        Err(NamesFileError::NotRegularFile { .. })
    ));

    let subdir = dir.path().join("dir");
    fs::create_dir(&subdir)?;
    assert!(matches!(
        read_child_names(&subdir, &target),
        Err(NamesFileError::NotRegularFile { .. })
    ));

    let link_to_fifo = dir.path().join("link-fifo");
    symlink(&fifo, &link_to_fifo)?;
    assert!(matches!(
        read_child_names(&link_to_fifo, &target),
        Err(NamesFileError::NotRegularFile { .. })
    ));

    let outside = dir.path().join("outside");
    fs::write(&outside, b"ok\n/etc/passwd\n")?;
    assert!(matches!(
        read_child_names(&outside, &target),
        Err(NamesFileError::OutsideTarget { line: 2, .. })
    ));

    for (raw, expected) in [
        (&b"."[..], NameError::CurrentDir),
        (b"..", NameError::ParentDir),
        (b"a/b", NameError::Separator),
        (b"a\0b", NameError::Nul),
        (b"/nix/store/", NameError::Empty),
    ] {
        let f = dir.path().join("bad");
        fs::write(&f, raw)?;
        assert!(matches!(
            read_child_names(&f, &target),
            Err(NamesFileError::NotOneName { reason, .. }) if reason == expected
        ));
    }

    let max = LIMITS.name_max as usize;
    let longest_allowed = "/nix/store/".len() + max + 1;
    let long_file = dir.path().join("long");
    let mut bytes = b"ok\n".to_vec();
    bytes.resize(bytes.len() + longest_allowed + 64, b'x');
    bytes.push(b'\n');
    fs::write(&long_file, &bytes)?;
    assert!(matches!(
        read_child_names(&long_file, &target),
        Err(NamesFileError::LineTooLong {
            line: 2,
            bound,
            ..
        }) if bound == longest_allowed
    ));

    assert!(matches!(
        read_child_names(&dir.path().join("missing"), &target),
        Err(NamesFileError::Unreadable { source, .. }) if source.kind() == io::ErrorKind::NotFound
    ));
    Ok(())
}

#[test]
fn build_namespace_surfaces_chained_error_message() -> TestResult {
    let env = Environment::new(1000, 100, Path::new("/srv"));
    let spec = NamespaceSpec {
        rules: vec![Rule::new("/a", ShareMode::Rw).with_target("/nonexistent/voidport/target")],
        ..NamespaceSpec::new(ns_name("broken")?)
    };
    let Err(err) = build_namespace(&spec, &env) else {
        return Err("expected missing graft error".into());
    };
    let rendered = render_error(&err);
    assert!(
        rendered.contains("/nonexistent/voidport/target"),
        "{rendered}"
    );
    Ok(())
}
