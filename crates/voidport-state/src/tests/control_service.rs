// SPDX-License-Identifier: AGPL-3.0-only

use std::fs;
use std::sync::Arc;

use tempfile::TempDir;
use voidport_control::{
    AdmittedMode, AuthMode, ErrorCode, HostDirectIo, NamespaceSpec, OwnershipSpec, PathResolution,
    PermissionMode, Reply, Request, Response, Rule, ShareMode, XattrRule, XattrVerdict,
};
use voidport_host::RecordHome;
use voidport_rules::{EffectiveMode, NamespacePath};

use super::mock_bridge::{MockBridge, spawn_service, spawn_service_with_version};
use super::{TestResult, ns_name};
use crate::{NamespaceChange, NoopBridge, RuntimeEvent, ShareKind, StateService, load_document};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_info_preserves_configured_version_and_propagates_bridge_error() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let custom_ver = "9.8.7-rc.42+custom";
    let (service, runner, io, _state_file) =
        spawn_service_with_version(&dir, bridge.clone(), custom_ver)?;

    let info = service.request(Request::ServerInfo {}).await;
    let Response::Ok {
        result:
            Reply::ServerInfo {
                version,
                node_descriptors,
                unnamed_node_descriptors,
                node_descriptor_budget,
                log_file,
                ..
            },
    } = info
    else {
        return Err(format!("expected ServerInfo, got {info:?}").into());
    };
    assert_eq!(version, custom_ver);
    assert_eq!(
        (
            node_descriptors,
            unnamed_node_descriptors,
            node_descriptor_budget
        ),
        (11, 2, Some(1024))
    );
    assert!(log_file.is_some());

    bridge.set_fail_counts(true)?;
    let err_info = service.request(Request::ServerInfo {}).await;
    assert_eq!(
        err_info.as_error().map(|e| e.code),
        Some(ErrorCode::Internal)
    );

    runner.stop().await?;
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn control_plane_resolve_share_subscriptions_and_attach_bridge() -> TestResult {
    let dir = TempDir::new()?;
    let project_dir = dir.path().join("project");
    fs::create_dir_all(&project_dir)?;

    let (bridge_a, runner_a) = MockBridge::spawn();
    let (service, runner, io, _state_file) = spawn_service(&dir, bridge_a.clone())?;

    assert_eq!(
        service
            .request(Request::NamespaceCreate {
                namespace: NamespaceSpec::new(ns_name("proj")?),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    assert_eq!(
        service
            .request(Request::NamespaceCreate {
                namespace: NamespaceSpec::new(ns_name("proj")?),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::AlreadyExists)
    );

    let mut sub = service
        .subscribe_shares(1, ns_name("proj")?, NamespacePath::root())
        .await?;
    assert!(sub.current().is_empty());

    assert_eq!(
        service
            .request(Request::RuleAdd {
                namespace: ns_name("proj")?,
                rule: Rule::new("/work/app", ShareMode::Rw)
                    .with_target(project_dir.display().to_string()),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    let Some(updated) = sub.changed().await else {
        return Err("expected share update".into());
    };
    assert_eq!(
        updated.get("/work/app").map(|e| (e.mode, e.kind)),
        Some((EffectiveMode::Rw, ShareKind::Directory))
    );

    let missing_target = dir.path().join("absent-graft-target");
    let bad_rule = service
        .request(Request::RuleAdd {
            namespace: ns_name("proj")?,
            rule: Rule::new("/broken", ShareMode::Ro)
                .with_target(missing_target.display().to_string()),
        })
        .await;
    let Some(bad_err) = bad_rule.as_error() else {
        return Err(format!("expected InvalidConfiguration, got {bad_rule:?}").into());
    };
    assert_eq!(bad_err.code, ErrorCode::InvalidConfiguration);
    assert!(
        bad_err.message.contains("No such file or directory")
            || bad_err.message.contains("os error 2"),
        "inner OS error must not be truncated: {}",
        bad_err.message
    );

    assert_eq!(
        service
            .request(Request::RuleAdd {
                namespace: ns_name("proj")?,
                rule: Rule::new("/work/app/secret", ShareMode::Hidden),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    assert_resolve_cases(&service, &project_dir).await?;

    let (bridge_b, runner_b) = MockBridge::spawn();
    service.attach_bridge(bridge_b.clone())?;
    assert_eq!(service.snapshot().await?.registry.len(), 1);
    let attached_events = bridge_b.take_events().await?;
    assert!(matches!(
        attached_events.as_slice(),
        [RuntimeEvent::NamespacesChanged { changes }] if changes.len() == 1
    ));

    runner.stop().await?;
    runner_a.stop().await?;
    runner_b.stop().await?;
    io.close().await;
    Ok(())
}

async fn assert_resolve_cases(service: &StateService, project_dir: &std::path::Path) -> TestResult {
    assert_eq!(
        service
            .request(Request::Resolve {
                namespace: ns_name("proj")?,
                path: "/work".to_owned(),
            })
            .await,
        Response::ok(Reply::Resolution {
            resolution: PathResolution::Synthesized {},
        })
    );
    assert_eq!(
        service
            .request(Request::Resolve {
                namespace: ns_name("proj")?,
                path: "/work/app/file.txt".to_owned(),
            })
            .await,
        Response::ok(Reply::Resolution {
            resolution: PathResolution::Host {
                mode: AdmittedMode::Rw,
                host_path: project_dir.join("file.txt").display().to_string(),
            },
        })
    );
    assert_eq!(
        service
            .request(Request::Resolve {
                namespace: ns_name("proj")?,
                path: "/work/app/secret".to_owned(),
            })
            .await,
        Response::ok(Reply::Resolution {
            resolution: PathResolution::Absent {},
        })
    );
    assert_eq!(
        service
            .request(Request::Resolve {
                namespace: ns_name("missing")?,
                path: "/".to_owned(),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::NotFound)
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn policy_mutations_validate_sidecar_on_create_and_emit_namespace_deleted() -> TestResult {
    let dir = TempDir::new()?;
    let (bridge, bridge_runner) = MockBridge::spawn();
    let (service, runner, io, state_file) = spawn_service(&dir, bridge.clone())?;

    let corrupt_path = RecordHome::for_state_file(&state_file)?.sidecar("corrupt");
    fs::write(&corrupt_path, "not = [valid toml")?;
    assert_eq!(
        service
            .request(Request::NamespaceCreate {
                namespace: NamespaceSpec::new(ns_name("corrupt")?),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::InvalidConfiguration)
    );

    let sidecar_path = RecordHome::for_state_file(&state_file)?.sidecar("proj");
    fs::write(&sidecar_path, "")?;

    assert_eq!(
        service
            .request(Request::NamespaceCreate {
                namespace: NamespaceSpec::new(ns_name("proj")?),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    assert!(sidecar_path.exists());

    assert_eq!(
        service
            .request(Request::XattrAdd {
                namespace: ns_name("proj")?,
                rule: XattrRule::new("user.*").with_write(XattrVerdict::Deny),
            })
            .await,
        Response::ok(Reply::Done {})
    );
    assert_eq!(
        service
            .request(Request::XattrAdd {
                namespace: ns_name("proj")?,
                rule: XattrRule::new("user.*").with_read(XattrVerdict::Allow),
            })
            .await
            .as_error()
            .map(|e| e.code),
        Some(ErrorCode::AlreadyExists)
    );
    apply_policy_mutations(&service).await?;

    let events = bridge.take_events().await?;
    let proj_name = ns_name("proj")?;
    assert!(events.iter().any(|ev| matches!(
        ev,
        RuntimeEvent::NamespacesChanged { changes }
            if matches!(changes.as_slice(), [NamespaceChange::Removed { name }] if name == &proj_name)
    )));
    assert!(
        events
            .iter()
            .any(|ev| matches!(ev, RuntimeEvent::NamespaceDeleted(name) if name == &proj_name)),
        "durable delete must emit RuntimeEvent::NamespaceDeleted: {events:?}"
    );
    assert!(
        sidecar_path.exists(),
        "state actor must not touch sidecar directly; MetadataActor owns retirement"
    );
    assert_eq!(load_document(&state_file)?.namespaces, Vec::new());

    runner.stop().await?;
    bridge_runner.stop().await?;
    io.close().await;
    Ok(())
}

async fn apply_policy_mutations(service: &StateService) -> TestResult {
    for req in [
        Request::XattrRemove {
            namespace: ns_name("proj")?,
            r#match: "user.*".to_owned(),
        },
        Request::OwnershipSet {
            namespace: ns_name("proj")?,
            ownership: OwnershipSpec::Static {
                uid: 1000,
                gid: 100,
            },
        },
        Request::PermissionSet {
            namespace: ns_name("proj")?,
            mode: PermissionMode::Passthrough,
        },
        Request::DirectIoSet {
            namespace: ns_name("proj")?,
            posture: HostDirectIo::Always,
        },
        Request::PrivilegedBitsSet {
            namespace: ns_name("proj")?,
            enabled: false,
        },
        Request::AuthSet {
            namespace: ns_name("proj")?,
            mode: AuthMode::None,
        },
        Request::NamespaceDelete {
            name: ns_name("proj")?,
        },
    ] {
        assert_eq!(service.request(req).await, Response::ok(Reply::Done {}));
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_mutations_and_reads_serialize_without_losing_updates() -> TestResult {
    let dir = TempDir::new()?;
    let (service, runner, io, state_file) = spawn_service(&dir, Arc::new(NoopBridge))?;

    let mut handles = Vec::new();
    for i in 0..16u32 {
        let svc = service.clone();
        let name = ns_name(&format!("ns-{i:02}"))?;
        handles.push(tokio::spawn(async move {
            let created = svc
                .request(Request::NamespaceCreate {
                    namespace: NamespaceSpec::new(name),
                })
                .await;
            assert_eq!(created, Response::ok(Reply::Done {}));
            let listed = svc.request(Request::NamespaceList {}).await;
            assert!(matches!(listed, Response::Ok { .. }));
        }));
    }
    for handle in handles {
        handle.await?;
    }

    assert_eq!(service.snapshot().await?.registry.len(), 16);
    assert_eq!(load_document(&state_file)?.namespaces.len(), 16);

    runner.stop().await?;
    io.close().await;
    Ok(())
}
