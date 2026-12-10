// SPDX-License-Identifier: AGPL-3.0-only

use std::error::Error;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use voidport_control::{ANY_CID, Listener, NamespaceSpec, OwnershipSpec, Rule, ShareMode};
use voidport_rules::{EffectiveMode, NamespacePath};

use super::{TestResult, ns_name};
use crate::{
    DEFAULT_NAMESPACE, Endpoint, Environment, LaunchSummary, Registry, SECURITY_SECTION, Seed,
    SeedError, ShareKind, SharedKind, SharedPath, StateDocument, Transport, build_namespace,
    share_set,
};

fn build_ns(dir: &Path, name: &str, rules: Vec<Rule>) -> Result<crate::Namespace, Box<dyn Error>> {
    let spec = NamespaceSpec {
        rules,
        ..NamespaceSpec::new(ns_name(name)?)
    };
    Ok(build_namespace(&spec, &Environment::new(1000, 100, dir))?)
}

#[test]
fn rule_child_ids_are_preserved_across_republish_and_never_reused_after_delete() -> TestResult {
    let dir = TempDir::new()?;
    let target = dir.path().display().to_string();
    let mut registry = Registry::new();

    let publish =
        |reg: &mut Registry, children: &[&str]| -> Result<Vec<(String, u64)>, Box<dyn Error>> {
            let rules = children
                .iter()
                .map(|child| Rule::new(format!("/{child}"), ShareMode::Ro).with_target(&target))
                .collect();
            drop(reg.insert(build_ns(dir.path(), "project", rules)?));
            let Some(ns) = reg.get(&ns_name("project")?) else {
                return Err("missing project".into());
            };
            Ok(ns
                .rules()
                .structural_children(&NamespacePath::default())
                .iter()
                .map(|c| (c.name().to_string(), c.id().get()))
                .collect())
        };

    let id_of = |list: &[(String, u64)], name: &str| {
        list.iter().find(|(n, _)| n == name).map(|(_, id)| *id)
    };
    let max_id = |list: &[(String, u64)]| list.iter().map(|(_, id)| *id).max();

    let first = publish(&mut registry, &["b", "d"])?;
    let second = publish(&mut registry, &["a", "b", "d"])?;
    assert_eq!(id_of(&first, "b"), id_of(&second, "b"));
    assert_eq!(id_of(&first, "d"), id_of(&second, "d"));
    assert!(id_of(&second, "a") > max_id(&first));

    assert!(registry.remove(&ns_name("project")?).is_some());
    let recreated = publish(&mut registry, &["b", "d"])?;
    assert!(
        recreated.iter().all(|(_, id)| Some(*id) > max_id(&second)),
        "deleted ids must never be reused: {recreated:?}"
    );
    Ok(())
}

#[test]
fn share_set_is_pure_and_covers_literals_allowlists_and_subpaths() -> TestResult {
    let dir = TempDir::new()?;
    let tree = dir.path().join("tree");
    let store = dir.path().join("store");
    fs::create_dir_all(tree.join("inner"))?;
    fs::create_dir_all(&store)?;
    let file = tree.join("read.txt");
    fs::write(&file, b"ok")?;
    fs::write(dir.path().join("store-paths"), b"bash\nglibc\n")?;

    let ns = build_ns(
        dir.path(),
        "test",
        vec![
            Rule::new("/project", ShareMode::Rw).with_target(tree.display().to_string()),
            Rule::new("/project/*", ShareMode::Hidden),
            Rule::new("/project/inner", ShareMode::Ro),
            Rule::new("/project/read", ShareMode::Ro).with_target(file.display().to_string()),
            Rule::new("/nix/store", ShareMode::Ro)
                .with_target(store.display().to_string())
                .with_names_file("store-paths"),
        ],
    )?;

    let root = share_set(&ns, &NamespacePath::root());
    assert_eq!(
        root.get("/project").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Rw, ShareKind::Directory))
    );
    assert_eq!(
        root.get("/project/inner").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Ro, ShareKind::Unknown))
    );
    assert_eq!(
        root.get("/project/read").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Ro, ShareKind::File))
    );
    assert_eq!(
        root.get("/nix/store").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Ro, ShareKind::Directory))
    );

    let scoped = share_set(&ns, &NamespacePath::parse("/project")?);
    assert_eq!(
        scoped.get("/").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Rw, ShareKind::Directory))
    );
    assert!(scoped.contains_key("/inner"));
    assert!(!scoped.contains_key("/nix/store"));
    Ok(())
}

#[test]
fn seed_is_additive_idempotent_and_refuses_conflicts_atomically() -> TestResult {
    let listener = Listener::Tcp {
        addr: "127.0.0.1:9000".parse()?,
    };
    let seed = Seed::new(
        "/srv/project",
        ns_name(DEFAULT_NAMESPACE)?,
        ShareMode::Rw,
        vec![listener.clone()],
    )?;
    let mut doc = StateDocument::default();
    assert!(seed.apply(&mut doc, Some(Path::new("/run/ctl.sock")))?);
    let after_first = doc.clone();
    assert!(!seed.apply(&mut doc, Some(Path::new("/run/ctl.sock")))?);
    assert_eq!(doc, after_first);

    let conflicting_mode = Seed::new(
        "/srv/project",
        ns_name(DEFAULT_NAMESPACE)?,
        ShareMode::Ro,
        vec![listener],
    )?;
    assert!(matches!(
        conflicting_mode.apply(&mut doc, None),
        Err(SeedError::RuleConflict { .. })
    ));
    assert_eq!(doc, after_first);

    let mut policy_doc = StateDocument::default();
    let mut occupied = NamespaceSpec::new(ns_name(DEFAULT_NAMESPACE)?);
    occupied.ownership = OwnershipSpec::Static { uid: 0, gid: 0 };
    policy_doc.namespaces.push(occupied);
    let before = policy_doc.clone();
    assert!(matches!(
        seed.apply(&mut policy_doc, None),
        Err(SeedError::NamespaceConflict { .. })
    ));
    assert_eq!(policy_doc, before);

    assert!(matches!(
        Seed::new("/srv/project", ns_name("share")?, ShareMode::Rw, Vec::new()),
        Err(SeedError::NoListener)
    ));
    Ok(())
}

#[test]
fn shared_path_and_launch_summary_format_correctly() -> TestResult {
    let dir = TempDir::new()?;
    let work = dir.path().join("work");
    fs::create_dir_all(work.join("real"))?;
    symlink("real", work.join("link"))?;

    let as_link = SharedPath::from_typed(Path::new("link"), &work)?;
    assert_eq!(as_link.kind(), SharedKind::Link);
    assert!(as_link.notice().is_some());

    let as_dir = SharedPath::from_typed(Path::new("link/."), &work)?;
    assert_eq!(as_dir.kind(), SharedKind::Directory);
    assert_eq!(as_dir.notice(), None);

    let endpoints = vec![
        Endpoint::Tcp("127.0.0.1:9001".parse()?),
        Endpoint::Unix(PathBuf::from("/run/vp/data.sock")),
        Endpoint::Vsock {
            cid: ANY_CID,
            port: 1024,
        },
        Endpoint::VhostUser(PathBuf::from("/run/vp/vhost.sock")),
    ];
    let summary = LaunchSummary::new(
        &ns_name("share")?,
        &endpoints,
        Path::new("/run/vp/control.sock"),
    );
    assert_eq!(summary.mounts.len(), 3);
    assert_eq!(summary.mounts[0].transport, Transport::Tcp);
    assert_eq!(summary.mounts[1].transport, Transport::Unix);
    assert_eq!(summary.mounts[2].transport, Transport::Vsock);
    assert_eq!(summary.mounts[2].url, "voidport+vsock://2:1024/@share");
    assert!(summary.plaintext_tcp);
    let Some(note) = summary.auth_note() else {
        return Err("expected tcp auth note".into());
    };
    assert!(note.contains(SECURITY_SECTION));
    let rendered = summary.to_string();
    assert!(rendered.contains("Mount from client:"), "{rendered}");
    Ok(())
}
