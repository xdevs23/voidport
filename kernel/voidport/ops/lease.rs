// SPDX-License-Identifier: GPL-2.0

use voidport_proto::ops::recall::{RecalledRequest, RecalledResponse, RenewRequest, RenewResponse};
use voidport_proto::ops::subscribe::{SubscribeRequest, SubscribeResponse};
use voidport_session::Window;

use super::{acknowledged_operations, Operation};
use crate::connection::ReplyTail;
use crate::session::{peer_error, ExtractError};

acknowledged_operations!(RecalledRequest => RecalledResponse);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Subscription {
    Made,
    Refused,
}

impl Operation for SubscribeRequest {
    type Response = SubscribeResponse;
    type Output = Subscription;

    fn extract(
        &self,
        _: &SubscribeResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<Subscription, ExtractError> {
        Ok(Subscription::Made)
    }

    fn refused(&self, status: i32) -> core::result::Result<Subscription, ExtractError> {
        let error = peer_error(status);
        if error == voidport_transport::errno::eopnotsupp() {
            Ok(Subscription::Refused)
        } else {
            Err(ExtractError::Local(error))
        }
    }
}

impl Operation for RenewRequest {
    type Response = RenewResponse;
    type Output = Option<Window>;

    fn extract(
        &self,
        response: &RenewResponse,
        _: &[u8],
        _: ReplyTail<'_>,
    ) -> core::result::Result<Option<Window>, ExtractError> {
        Ok(Window::from_nanos(
            response.window_ns.get(),
            response.period_ns.get(),
        ))
    }
}
