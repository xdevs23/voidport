#![forbid(unsafe_code)]

#[cfg(feature = "client")]
pub mod client;
pub mod listener;
pub mod policy;
pub mod request;
pub mod response;
pub mod socket;

pub use socket::{
    DEFAULT_CONTROL_SOCKET, default_control_sockets, user_control_socket, user_state_directory,
};
#[cfg(feature = "client")]
pub use socket::{NoControlSocket, find_control_socket};

pub use listener::{ANY_CID, ANY_PORT, Listener, VsockPort};
pub use policy::{
    AuthMode, DEFAULT_SQUASH_ID, HostDirectIo, HostId, IdMapping, IdSentinel, MetadataBackend,
    MetadataSpec, NamespaceName, NamespaceNameError, NamespaceSpec, OwnershipMode, OwnershipSpec,
    PermissionMode, Rule, RuleKey, ShareMode, UnknownMode, UnmappedPolicy, XattrRule, XattrVerdict,
};
pub use request::{CALLS, OPERATIONS, Request, STREAMS, parse_request};
pub use response::{
    AdmittedMode, ControlError, ErrorCode, ListenerInfo, NamespaceSummary, Notice, PathResolution,
    Reply, Response, SessionSummary,
};

#[cfg(feature = "client")]
pub use client::{Answer, Client, ClientError, Closer, Subscription};
