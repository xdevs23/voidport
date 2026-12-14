use std::fmt;

use serde::{Deserialize, Serialize};

use crate::policy::{
    AuthMode, HostDirectIo, NamespaceName, NamespaceSpec, OwnershipMode, PermissionMode,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase", deny_unknown_fields)]
pub enum Response<T = Reply> {
    Ok { result: T },
    Error { error: ControlError },
}

impl<T> Response<T> {
    #[must_use]
    pub fn ok(result: T) -> Self {
        Self::Ok { result }
    }

    #[must_use]
    pub fn error(error: ControlError) -> Self {
        Self::Error { error }
    }

    #[must_use]
    pub fn as_error(&self) -> Option<&ControlError> {
        match self {
            Self::Ok { .. } => None,
            Self::Error { error } => Some(error),
        }
    }
}

impl<T> From<ControlError> for Response<T> {
    fn from(error: ControlError) -> Self {
        Self::error(error)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "notice", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Notice {
    Subscribed {},
    Changed {},
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reply {
    Done {},
    ServerInfo {
        version: String,
        state_file: String,
        control_socket: String,
        namespaces: usize,
        #[serde(default)]
        listeners: Vec<ListenerInfo>,
        #[serde(default)]
        node_descriptors: usize,
        #[serde(default)]
        unnamed_node_descriptors: usize,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        node_descriptor_budget: Option<usize>,
        #[serde(default)]
        log_file: Option<String>,
    },
    NamespaceList {
        namespaces: Vec<NamespaceSummary>,
    },
    Namespace {
        namespace: NamespaceSpec,
    },
    Listener {
        listener: ListenerInfo,
    },
    SessionList {
        sessions: Vec<SessionSummary>,
    },
    Resolution {
        resolution: PathResolution,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
pub enum PathResolution {
    Host {
        mode: AdmittedMode,
        host_path: String,
    },
    Synthesized {},
    Absent {},
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AdmittedMode {
    Rw,
    Ro,
    Immutable,
}

impl fmt::Display for AdmittedMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Rw => "rw",
            Self::Ro => "ro",
            Self::Immutable => "immutable",
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamespaceSummary {
    pub name: NamespaceName,
    pub ownership: OwnershipMode,
    pub permission: PermissionMode,
    pub direct_io: HostDirectIo,
    pub auth: AuthMode,
    pub rules: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenerInfo {
    pub transport: String,
    pub endpoint: String,
}

impl ListenerInfo {
    #[must_use]
    pub fn new(transport: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            transport: transport.into(),
            endpoint: endpoint.into(),
        }
    }
}

impl fmt::Display for ListenerInfo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.transport, self.endpoint)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionSummary {
    pub id: u64,
    pub namespace: NamespaceName,
    pub subpath: String,
    pub transport: String,
    pub peer: String,
    pub connections: usize,
    pub nodes: usize,
    pub handles: usize,
    #[serde(default)]
    pub subscribed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(deny_unknown_fields)]
#[error("{code}: {message}")]
pub struct ControlError {
    pub code: ErrorCode,
    pub message: String,
}

impl ControlError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum ErrorCode {
    MalformedRequest,
    UnknownOperation,
    InvalidRequest,
    NotFound,
    AlreadyExists,
    InvalidConfiguration,
    BindFailed,
    PersistFailed,
    ShuttingDown,
    Internal,
}

impl ErrorCode {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MalformedRequest => "malformed-request",
            Self::UnknownOperation => "unknown-operation",
            Self::InvalidRequest => "invalid-request",
            Self::NotFound => "not-found",
            Self::AlreadyExists => "already-exists",
            Self::InvalidConfiguration => "invalid-configuration",
            Self::BindFailed => "bind-failed",
            Self::PersistFailed => "persist-failed",
            Self::ShuttingDown => "shutting-down",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_envelope_round_trips() {
        let cases = [
            (
                Response::ok(Reply::Done {}),
                r#"{"status":"ok","result":{"reply":"done"}}"#,
            ),
            (
                Response::ok(Reply::NamespaceList {
                    namespaces: Vec::new(),
                }),
                r#"{"status":"ok","result":{"reply":"namespace-list","namespaces":[]}}"#,
            ),
            (
                Response::error(ControlError::new(ErrorCode::NotFound, "no such namespace")),
                r#"{"status":"error","error":{"code":"not-found","message":"no such namespace"}}"#,
            ),
        ];
        for (response, encoded) in cases {
            assert_eq!(
                serde_json::to_string(&response).expect("serializable"),
                encoded
            );
            assert_eq!(
                serde_json::from_str::<Response>(encoded).expect("parses"),
                response
            );
        }
    }

    #[test]
    fn notices_use_response_envelope() {
        let cases = [
            (
                Response::ok(Notice::Subscribed {}),
                r#"{"status":"ok","result":{"notice":"subscribed"}}"#,
            ),
            (
                Response::ok(Notice::Changed {}),
                r#"{"status":"ok","result":{"notice":"changed"}}"#,
            ),
            (
                Response::error(ControlError::new(ErrorCode::UnknownOperation, "subscribe")),
                r#"{"status":"error","error":{"code":"unknown-operation","message":"subscribe"}}"#,
            ),
        ];
        for (notice, encoded) in cases {
            assert_eq!(
                serde_json::to_string(&notice).expect("serializable"),
                encoded
            );
            assert_eq!(
                serde_json::from_str::<Response<Notice>>(encoded).expect("parses"),
                notice
            );
        }
        assert!(
            serde_json::from_str::<Response<Notice>>(
                r#"{"status":"ok","result":{"reply":"done"}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn errors_carry_a_code_and_a_message() {
        let error = ControlError::new(ErrorCode::InvalidConfiguration, "namespace \"p\": bad rule");
        assert_eq!(
            error.to_string(),
            "invalid-configuration: namespace \"p\": bad rule"
        );
        let response = Response::<Reply>::from(error.clone());
        assert_eq!(response.as_error(), Some(&error));
        assert_eq!(Response::ok(Reply::Done {}).as_error(), None);
    }

    #[test]
    fn every_error_code_has_a_stable_wire_spelling() {
        let codes = [
            ErrorCode::MalformedRequest,
            ErrorCode::UnknownOperation,
            ErrorCode::InvalidRequest,
            ErrorCode::NotFound,
            ErrorCode::AlreadyExists,
            ErrorCode::InvalidConfiguration,
            ErrorCode::BindFailed,
            ErrorCode::PersistFailed,
            ErrorCode::ShuttingDown,
            ErrorCode::Internal,
        ];
        for code in codes {
            let encoded = serde_json::to_string(&code).expect("serializable");
            assert_eq!(encoded, format!("\"{}\"", code.as_str()));
            assert_eq!(
                serde_json::from_str::<ErrorCode>(&encoded).expect("parses"),
                code
            );
        }
    }

    #[test]
    fn server_info_carries_the_bound_listeners() {
        let reply = Reply::ServerInfo {
            version: "0.1.0".to_owned(),
            state_file: "/srv/state.toml".to_owned(),
            control_socket: "/run/control.sock".to_owned(),
            namespaces: 1,
            listeners: vec![
                ListenerInfo::new("tcp", "127.0.0.1:40404"),
                ListenerInfo::new("unix", "/srv/data.sock"),
            ],
            node_descriptors: 17,
            unnamed_node_descriptors: 2,
            node_descriptor_budget: Some(4096),
            log_file: Some("/srv/voidportd.log".to_owned()),
        };
        let encoded = serde_json::to_string(&reply).expect("serializable");
        assert!(
            encoded.contains(r#""listeners":[{"transport":"tcp","endpoint":"127.0.0.1:40404"}"#),
            "{encoded}"
        );
        assert!(
            encoded.contains(
                r#""node_descriptors":17,"unnamed_node_descriptors":2,"node_descriptor_budget":4096"#
            ),
            "{encoded}"
        );
        assert!(
            encoded.contains(r#""log_file":"/srv/voidportd.log""#),
            "{encoded}"
        );
        assert_eq!(
            serde_json::from_str::<Reply>(&encoded).expect("parses"),
            reply
        );
        assert_eq!(
            ListenerInfo::new("tcp", "127.0.0.1:40404").to_string(),
            "tcp 127.0.0.1:40404"
        );

        let older = r#"{"reply":"server-info","version":"0.1.0","state_file":"s","control_socket":"c","namespaces":0}"#;
        let unbounded = Reply::ServerInfo {
            version: "0.1.0".to_owned(),
            state_file: "s".to_owned(),
            control_socket: "c".to_owned(),
            namespaces: 0,
            listeners: Vec::new(),
            node_descriptors: 0,
            unnamed_node_descriptors: 0,
            node_descriptor_budget: None,
            log_file: None,
        };
        assert_eq!(
            serde_json::from_str::<Reply>(older).expect("parses"),
            unbounded
        );
        let unbounded_encoded = serde_json::to_string(&unbounded).expect("serializable");
        assert!(
            !unbounded_encoded.contains("node_descriptor_budget"),
            "{unbounded_encoded}"
        );
        assert_eq!(
            serde_json::from_str::<Reply>(&unbounded_encoded).expect("parses"),
            unbounded
        );
    }

    #[test]
    fn a_bound_listener_is_a_reply_of_its_own() {
        let reply = Reply::Listener {
            listener: ListenerInfo::new("tcp", "127.0.0.1:40404"),
        };
        let encoded = serde_json::to_string(&reply).expect("serializable");
        assert_eq!(
            encoded,
            r#"{"reply":"listener","listener":{"transport":"tcp","endpoint":"127.0.0.1:40404"}}"#
        );
        assert_eq!(
            serde_json::from_str::<Reply>(&encoded).expect("parses"),
            reply
        );
    }

    #[test]
    fn session_summaries_describe_one_mount() {
        let summary = SessionSummary {
            id: 7,
            namespace: NamespaceName::new("project").expect("valid"),
            subpath: "/project".to_owned(),
            transport: "tcp".to_owned(),
            peer: "127.0.0.1:34000".to_owned(),
            connections: 2,
            nodes: 3,
            handles: 1,
            subscribed: true,
        };
        let encoded = serde_json::to_string(&summary).expect("serializable");
        assert_eq!(
            encoded,
            r#"{"id":7,"namespace":"project","subpath":"/project","transport":"tcp","peer":"127.0.0.1:34000","connections":2,"nodes":3,"handles":1,"subscribed":true}"#
        );
        assert_eq!(
            serde_json::from_str::<SessionSummary>(&encoded).expect("parses"),
            summary
        );
        let envelope = serde_json::to_string(&Response::ok(Reply::SessionList {
            sessions: vec![summary],
        }))
        .expect("serializable");
        assert!(
            envelope.starts_with(r#"{"status":"ok","result":{"reply":"session-list""#),
            "{envelope}"
        );
    }

    #[test]
    fn summaries_describe_a_namespace_at_a_glance() {
        let summary = NamespaceSummary {
            name: NamespaceName::new("project").expect("valid"),
            ownership: OwnershipMode::Map,
            permission: PermissionMode::Passthrough,
            direct_io: HostDirectIo::Cached,
            auth: AuthMode::None,
            rules: 3,
        };
        let encoded = serde_json::to_string(&summary).expect("serializable");
        assert_eq!(
            encoded,
            r#"{"name":"project","ownership":"map","permission":"passthrough","direct_io":"cached","auth":"none","rules":3}"#
        );
        assert_eq!(
            serde_json::from_str::<NamespaceSummary>(&encoded).expect("parses"),
            summary
        );
    }
}
