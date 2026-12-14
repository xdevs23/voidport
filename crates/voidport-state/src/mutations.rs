// SPDX-License-Identifier: AGPL-3.0-only

use std::path::PathBuf;
use std::sync::Arc;

use tokio::sync::oneshot;
use voidport_actor::IoPool;
use voidport_control::{
    ControlError, ErrorCode, Listener, NamespaceName, NamespaceSpec, Reply, Request, RuleKey,
    VsockPort,
};
use voidport_host::{RecordHome, SidecarMetadataStore};
use voidport_rules::{RuleChildIds, TableError, XattrRulesError};

use crate::bridge::{AddListenerError, BridgeError, RuntimeBridge};
use crate::build::{NamespaceError, build_namespace};
use crate::document::{Environment, StateDocument, render_error};
use crate::namespace::Namespace;
use crate::persist::{PersistError, persist};

pub(crate) enum ReadOp {
    ServerInfo,
    NamespaceList,
    NamespaceShow {
        name: NamespaceName,
    },
    Resolve {
        namespace: NamespaceName,
        path: String,
    },
    SessionList,
    SessionListOnceDisconnected,
}

pub(crate) type DocMutator =
    Box<dyn FnOnce(&mut StateDocument) -> Result<DocumentEdit, ControlError> + Send>;

pub(crate) enum MutateOp {
    Namespace(DocMutator),
    ListenerAdd(Listener),
    ListenerRemove(String),
}

pub(crate) enum ClassifiedRequest {
    Read(ReadOp),
    Mutate(MutateOp),
    Stream,
}

fn doc_edit(
    edit: impl FnOnce(&mut StateDocument) -> Result<DocumentEdit, ControlError> + Send + 'static,
) -> ClassifiedRequest {
    ClassifiedRequest::Mutate(MutateOp::Namespace(Box::new(edit)))
}

fn ns_edit(
    name: NamespaceName,
    edit: impl FnOnce(&mut NamespaceSpec) -> Result<(), ControlError> + Send + 'static,
) -> ClassifiedRequest {
    doc_edit(move |doc| {
        let spec = doc.namespace_mut(&name).ok_or_else(|| not_found(&name))?;
        edit(spec)?;
        Ok(DocumentEdit::Upsert(name))
    })
}

fn ns_set(
    name: NamespaceName,
    edit: impl FnOnce(&mut NamespaceSpec) + Send + 'static,
) -> ClassifiedRequest {
    ns_edit(name, move |spec| {
        edit(spec);
        Ok(())
    })
}

fn remove_rule(
    spec: &mut NamespaceSpec,
    path: &str,
    matches: Option<&str>,
    names_file: Option<&str>,
) -> Result<(), ControlError> {
    let key = RuleKey {
        path,
        matches,
        names_file,
    };
    let idx = spec
        .rules
        .iter()
        .position(|r| r.keyed_by(key))
        .ok_or_else(|| {
            ControlError::new(
                ErrorCode::NotFound,
                format!(
                    "namespace {:?} does not contain rule {key}",
                    spec.name.as_str()
                ),
            )
        })?;
    drop(spec.rules.remove(idx));
    Ok(())
}

fn remove_xattr(spec: &mut NamespaceSpec, matches: &str) -> Result<(), ControlError> {
    let idx = spec
        .xattr
        .iter()
        .position(|r| r.r#match == matches)
        .ok_or_else(|| {
            ControlError::new(
                ErrorCode::NotFound,
                format!(
                    "namespace {:?} does not contain an attribute rule matching {matches:?}",
                    spec.name.as_str()
                ),
            )
        })?;
    drop(spec.xattr.remove(idx));
    Ok(())
}

pub(crate) fn classify(request: Request) -> ClassifiedRequest {
    match request {
        Request::ServerInfo {} => ClassifiedRequest::Read(ReadOp::ServerInfo),
        Request::NamespaceList {} => ClassifiedRequest::Read(ReadOp::NamespaceList),
        Request::NamespaceShow { name } => ClassifiedRequest::Read(ReadOp::NamespaceShow { name }),
        Request::Resolve { namespace, path } => {
            ClassifiedRequest::Read(ReadOp::Resolve { namespace, path })
        }
        Request::Subscribe {} => ClassifiedRequest::Stream,
        Request::SessionList {} => ClassifiedRequest::Read(ReadOp::SessionList),
        Request::SessionListOnceDisconnected {} => {
            ClassifiedRequest::Read(ReadOp::SessionListOnceDisconnected)
        }
        Request::NamespaceCreate { namespace } => doc_edit(move |doc| {
            let name = namespace.name.clone();
            if doc.namespace(&name).is_some() {
                return Err(ControlError::new(
                    ErrorCode::AlreadyExists,
                    format!("namespace {:?} already exists", name.as_str()),
                ));
            }
            doc.namespaces.push(namespace);
            Ok(DocumentEdit::Upsert(name))
        }),
        Request::NamespaceDelete { name } => doc_edit(move |doc| {
            let idx = doc
                .namespaces
                .iter()
                .position(|ns| ns.name == name)
                .ok_or_else(|| not_found(&name))?;
            drop(doc.namespaces.remove(idx));
            Ok(DocumentEdit::Remove(name))
        }),
        Request::RuleAdd { namespace, rule } => ns_set(namespace, move |s| s.rules.push(rule)),
        Request::RuleRemove {
            namespace,
            path,
            r#match,
            names_file,
        } => ns_edit(namespace, move |s| {
            remove_rule(s, &path, r#match.as_deref(), names_file.as_deref())
        }),
        Request::XattrAdd { namespace, rule } => ns_set(namespace, move |s| s.xattr.push(rule)),
        Request::XattrRemove {
            namespace,
            r#match: matches,
        } => ns_edit(namespace, move |s| remove_xattr(s, &matches)),
        Request::OwnershipSet {
            namespace,
            ownership,
        } => ns_set(namespace, move |s| s.ownership = ownership),
        Request::PermissionSet { namespace, mode } => {
            ns_set(namespace, move |s| s.permission = mode)
        }
        Request::DirectIoSet { namespace, posture } => {
            ns_set(namespace, move |s| s.direct_io = posture)
        }
        Request::PrivilegedBitsSet { namespace, enabled } => {
            ns_set(namespace, move |s| s.privileged_bits = enabled)
        }
        Request::AuthSet { namespace, mode } => ns_set(namespace, move |s| s.auth = mode),
        Request::ListenerAdd { listener } => {
            ClassifiedRequest::Mutate(MutateOp::ListenerAdd(listener))
        }
        Request::ListenerRemove { endpoint } => {
            ClassifiedRequest::Mutate(MutateOp::ListenerRemove(endpoint))
        }
    }
}

pub(crate) enum DocumentEdit {
    Upsert(NamespaceName),
    Remove(NamespaceName),
}

pub(crate) enum BuiltChange {
    Upsert {
        namespace: Box<Namespace>,
        next_ids: RuleChildIds,
    },
    Remove(NamespaceName),
}

pub(crate) struct CommittedMutation {
    pub(crate) document: StateDocument,
    pub(crate) change: Option<BuiltChange>,
    pub(crate) reply: Result<Reply, ControlError>,
    pub(crate) warning: Option<(PathBuf, std::io::Error)>,
}

pub(crate) type MutationOutcome = Result<Box<CommittedMutation>, ControlError>;

pub(crate) struct NamespaceIoContext {
    pub(crate) previous: Option<Arc<Namespace>>,
    pub(crate) rule_child_ids: RuleChildIds,
    pub(crate) validate_sidecar: Option<RecordHome>,
    pub(crate) environment: Environment,
    pub(crate) state_file: PathBuf,
}

fn build_change(
    document: &StateDocument,
    edit: DocumentEdit,
    mut ctx: NamespaceIoContext,
) -> Result<BuiltChange, ControlError> {
    let name = match edit {
        DocumentEdit::Upsert(name) => name,
        DocumentEdit::Remove(name) => return Ok(BuiltChange::Remove(name)),
    };
    let spec = document
        .namespace(&name)
        .ok_or_else(|| internal("edited namespace missing from document"))?;
    let mut namespace = build_namespace(spec, &ctx.environment).map_err(|source| {
        let code = if matches!(
            source,
            NamespaceError::Rules(TableError::DuplicatePath { .. })
                | NamespaceError::XattrRules(XattrRulesError::DuplicateMatch { .. })
        ) {
            ErrorCode::AlreadyExists
        } else {
            ErrorCode::InvalidConfiguration
        };
        ControlError::new(
            code,
            format!("namespace {:?}: {}", name.as_str(), render_error(&source)),
        )
    })?;
    namespace.number_rule_children_after(ctx.previous.as_deref(), &mut ctx.rule_child_ids);
    if let Some(home) = ctx.validate_sidecar {
        drop(
            SidecarMetadataStore::open(name.as_str(), &home).map_err(|source| {
                ControlError::new(
                    ErrorCode::InvalidConfiguration,
                    format!("namespace {:?}: {}", name.as_str(), render_error(&source)),
                )
            })?,
        );
    }
    Ok(BuiltChange::Upsert {
        namespace: Box::new(namespace),
        next_ids: ctx.rule_child_ids,
    })
}

pub(crate) fn run_namespace_io(
    document: StateDocument,
    edit: DocumentEdit,
    ctx: NamespaceIoContext,
) -> MutationOutcome {
    let state_file = ctx.state_file.clone();
    let change = build_change(&document, edit, ctx)?;
    let warning = match persist(&document, &state_file) {
        Ok(()) => None,
        Err(PersistError::Committed { path, source }) => Some((path, source)),
        Err(source) => {
            return Err(ControlError::new(
                ErrorCode::PersistFailed,
                render_error(&source),
            ));
        }
    };
    Ok(Box::new(CommittedMutation {
        document,
        change: Some(change),
        reply: Ok(Reply::Done {}),
        warning,
    }))
}

pub(crate) fn is_duplicate_listener(existing: &[Listener], candidate: &Listener) -> bool {
    let ephemeral = matches!(candidate, Listener::Tcp { addr } if addr.port() == 0)
        || matches!(
            candidate,
            Listener::Vsock {
                port: VsockPort::Any,
                ..
            }
        );
    !ephemeral && existing.contains(candidate)
}

pub(crate) async fn run_listener_add(
    previous_document: StateDocument,
    document: StateDocument,
    listener: Listener,
    state_file: PathBuf,
    io: IoPool,
    bridge: Arc<dyn RuntimeBridge>,
) -> MutationOutcome {
    let (committed_tx, mut committed_rx) = oneshot::channel();
    let doc_to_persist = document.clone();
    let persist_path = state_file.clone();
    let persist_fn: Box<dyn FnOnce() -> Result<(), PersistError> + Send> =
        Box::new(move || match persist(&doc_to_persist, &persist_path) {
            Ok(()) => {
                drop(committed_tx.send(None));
                Ok(())
            }
            Err(PersistError::Committed { path, source }) => {
                drop(committed_tx.send(Some((path, source))));
                Ok(())
            }
            Err(err) => Err(err),
        });

    match bridge.add_listener(listener, persist_fn).await {
        Ok(info) => {
            let warning = committed_rx.try_recv().ok().flatten();
            Ok(Box::new(CommittedMutation {
                document,
                change: None,
                reply: Ok(Reply::Listener { listener: info }),
                warning,
            }))
        }
        Err(AddListenerError::Persist(err)) => Err(ControlError::new(
            ErrorCode::PersistFailed,
            render_error(&err),
        )),
        Err(AddListenerError::Bridge(err)) => {
            if committed_rx.try_recv().is_ok()
                && let Err(rb_err) = persist_on_pool(&io, previous_document, state_file).await
            {
                tracing::error!(%rb_err, "failed to roll back state file after listener activation error");
            }
            Err(err.into_control_error())
        }
    }
}

pub(crate) async fn run_listener_remove(
    mut document: StateDocument,
    endpoint: String,
    state_file: PathBuf,
    io: IoPool,
    bridge: Arc<dyn RuntimeBridge>,
) -> MutationOutcome {
    let Some(config) = bridge
        .lookup_listener_config(endpoint.clone())
        .await
        .map_err(BridgeError::into_control_error)?
    else {
        return Err(BridgeError::ListenerNotFound { endpoint }.into_control_error());
    };
    let idx = document
        .server
        .listeners
        .iter()
        .position(|h| *h == config)
        .ok_or_else(|| internal("bound listener missing from state document"))?;
    let previous_document = document.clone();
    drop(document.server.listeners.remove(idx));

    let warning = persist_on_pool(&io, document.clone(), state_file.clone()).await?;
    let reply = match bridge
        .close_listener(endpoint.clone())
        .await
        .map_err(BridgeError::into_control_error)
    {
        Ok(closed) => {
            if !closed {
                tracing::warn!(endpoint, "the removed data listener was no longer live");
            }
            Ok(Reply::Done {})
        }
        Err(error) => {
            if matches!(bridge.lookup_listener_config(endpoint).await, Ok(None)) {
                Err(error)
            } else {
                if let Err(rb_err) = persist_on_pool(&io, previous_document, state_file).await {
                    tracing::error!(
                        %rb_err,
                        "failed to roll back state file after listener close error"
                    );
                }
                return Err(error);
            }
        }
    };
    Ok(Box::new(CommittedMutation {
        document,
        change: None,
        reply,
        warning,
    }))
}

async fn persist_on_pool(
    io: &IoPool,
    document: StateDocument,
    state_file: PathBuf,
) -> Result<Option<(PathBuf, std::io::Error)>, ControlError> {
    match io.spawn(move || persist(&document, &state_file)).await {
        Ok(Ok(())) => Ok(None),
        Ok(Err(PersistError::Committed { path, source })) => Ok(Some((path, source))),
        Ok(Err(source)) => Err(ControlError::new(
            ErrorCode::PersistFailed,
            render_error(&source),
        )),
        Err(error) => Err(internal(&error.to_string())),
    }
}

pub(crate) fn not_found(name: &NamespaceName) -> ControlError {
    ControlError::new(
        ErrorCode::NotFound,
        format!("namespace {:?} does not exist", name.as_str()),
    )
}

pub(crate) fn internal(message: &str) -> ControlError {
    ControlError::new(ErrorCode::Internal, message.to_owned())
}
