// SPDX-License-Identifier: GPL-2.0

use voidport_proto::ops::recall::{RecalledRequest, RecalledResponse, RenewRequest, RenewResponse};
use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};
use voidport_session::Window;

use super::{acknowledged_operations, Operation};
use crate::connection::Landing;
use crate::session::{peer_error, ExtractError};

acknowledged_operations!(RecalledRequest => RecalledResponse);

/// Whether the server sends the recalls of the leases of the session to the
/// mount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Subscription {
    Made,
    /// The server does not lease a file to the session, as on a virtio
    /// device, which does not send a notification.
    Refused,
}

impl Operation for SubscribeRequest {
    type Response = SubscribeResponse;
    type Output = Subscription;

    fn extract(
        &self,
        _: &SubscribeResponse,
        _: &[u8],
        _: &Landing,
    ) -> core::result::Result<Subscription, ExtractError> {
        Ok(Subscription::Made)
    }

    /// The server refuses with `EOPNOTSUPP` a subscription on a transport that
    /// does not send notifications. Any other status is the error it contains.
    fn refused(&self, status: i32) -> core::result::Result<Subscription, ExtractError> {
        let error = peer_error(status);
        if error == crate::errno::eopnotsupp() {
            Ok(Subscription::Refused)
        } else {
            Err(ExtractError::Local(error))
        }
    }
}

impl Operation for RenewRequest {
    type Response = RenewResponse;
    /// `None` when the server does not grant a window.
    type Output = Option<Window>;

    fn extract(
        &self,
        response: &RenewResponse,
        _: &[u8],
        _: &Landing,
    ) -> core::result::Result<Option<Window>, ExtractError> {
        Ok(Window::from_nanos(
            response.window_ns.get(),
            response.period_ns.get(),
        ))
    }
}
