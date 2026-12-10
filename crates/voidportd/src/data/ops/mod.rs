// SPDX-License-Identifier: AGPL-3.0-only

pub mod attr;
pub mod dax;
pub mod dir;
pub mod file;
pub mod io;
pub mod lock;
pub mod node;
pub mod readdir;
mod readdir_scan;
pub mod rename;
pub mod xattr;

use std::os::fd::BorrowedFd;
use std::sync::Arc;

use rustix::fs::Mode;
use rustix::io::Errno;
use voidport_actor::try_vec_with_capacity;
use voidport_coherence::ChannelId;
use voidport_linux_limits::LIMITS;
use voidport_proto::fixed::FixedFrame;
use voidport_proto::frame::{Frame, FrameWriter};
use voidport_proto::message::{RequestBody, ResponseBody};
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::connection::{
    OutcomeRequest, OutcomeResponse, RetireRequest, RetireResponse, outcome_state,
};
use voidport_proto::ops::recall::{RenewRequest, RenewResponse};
use voidport_proto::ops::subscribe::{
    SubscribeRequest, SubscribeResponse, UnsubscribeRequest, UnsubscribeResponse,
};
use voidport_proto::piece::{self, Closing};
use voidport_rules::Name;
use voidport_session::Window;
use voidport_session::replay::{self, Settle};
use voidport_transport::FrameOutcome;
use zerocopy::byteorder::little_endian::{U32, U64};

use crate::data::ResultTraceExt as _;
use crate::data::plane::DataPlane;
use crate::data::session::{RequestOutcome, SessionHandle};

pub struct OpCtx<'a> {
    pub plane: &'a DataPlane,
    pub session: &'a SessionHandle,
    pub session_conn_id: u64,
    pub dax_window: Option<ChannelId>,
    pub request_id: u64,
}

impl OpCtx<'_> {
    /// # Errors
    /// Returns `Errno::IO` if encoding fails.
    pub fn reply<R: ResponseBody>(&self, body: &R) -> Result<FrameOutcome, Errno> {
        let frame = FixedFrame::response(self.request_id, body).map_err(|_| Errno::IO)?;
        Ok(FrameOutcome::Fixed(frame))
    }

    /// # Errors
    /// Returns `Errno::NOMEM` or `Errno::IO` if allocating or encoding fails.
    pub fn reply_with_payload<R: ResponseBody>(
        &self,
        body: &R,
        payload: &[u8],
    ) -> Result<FrameOutcome, Errno> {
        let total = FrameWriter::response_len::<R>(payload.len());
        let mut buf = try_vec_with_capacity(total).map_err(|_| Errno::NOMEM)?;
        buf.resize(total, 0);
        let mut writer = FrameWriter::response(&mut buf, &LIMITS, self.request_id, body)
            .map_err(|_| Errno::IO)?;
        writer.payload(payload).map_err(|_| Errno::IO)?;
        let len = writer.finish().map_err(|_| Errno::IO)?.len();
        buf.truncate(len);
        Ok(FrameOutcome::Reply(buf))
    }
}

pub(crate) fn expect_request<T: RequestBody>(frame: &Frame<'_>) -> Result<(), Errno> {
    frame.request::<T>().map(|_| ()).map_err(|_| Errno::INVAL)
}

/// # Errors
/// Returns `Errno::INVAL` if `raw` is not a valid single path component name.
pub fn name_of(raw: &[u8]) -> Result<Name, Errno> {
    Name::new(raw).map_err(|_| Errno::INVAL)
}

#[must_use]
pub fn is_settled_opcode(opcode: Opcode) -> bool {
    opcode.has_response() && replay::settle(opcode) == Settle::Ask
}

pub async fn dispatch(ctx: &OpCtx<'_>, opcode: Opcode, frame_bytes: Vec<u8>) -> FrameOutcome {
    let settled = is_settled_opcode(opcode);
    ctx.session
        .record_read(ctx.session_conn_id, ctx.request_id, settled);

    let outcome = match dispatch_inner(ctx, opcode, &frame_bytes).await {
        Ok(ok) => ok,
        Err(errno) => FrameOutcome::Error(errno),
    };

    if settled {
        let is_intr = matches!(outcome, FrameOutcome::Error(Errno::INTR));
        let kept: Option<Arc<[u8]>> = match &outcome {
            FrameOutcome::Reply(bytes) => Some(Arc::from(bytes.as_slice())),
            FrameOutcome::Fixed(frame) | FrameOutcome::FixedThen(frame, _) => {
                Some(Arc::from(frame.as_ref()))
            }
            FrameOutcome::Error(errno) => {
                FixedFrame::error_response(ctx.request_id, opcode, -errno.raw_os_error())
                    .ok()
                    .map(|f| Arc::from(f.as_ref()))
            }
            FrameOutcome::Silent => None,
        };
        if let Some(bytes) = kept {
            ctx.session
                .keep_reply(ctx.session_conn_id, ctx.request_id, bytes, is_intr);
        }
    }
    outcome
}

async fn dispatch_inner(
    ctx: &OpCtx<'_>,
    opcode: Opcode,
    frame_bytes: &[u8],
) -> Result<FrameOutcome, Errno> {
    let frame = Frame::parse(frame_bytes, &LIMITS).map_err(|_| Errno::INVAL)?;
    match opcode {
        Opcode::Hello => Err(Errno::PROTO),
        Opcode::Forget => {
            attr::forget(ctx, &frame)?;
            Ok(FrameOutcome::Silent)
        }
        Opcode::Lookup => node::lookup(ctx, &frame).await,
        Opcode::Getattr => attr::getattr(ctx, &frame).await,
        Opcode::Setattr => attr::setattr(ctx, &frame).await,
        Opcode::Readlink => node::readlink(ctx, &frame).await,
        Opcode::Statfs => node::statfs(ctx, &frame).await,
        Opcode::Mkdir => dir::mkdir(ctx, &frame).await,
        Opcode::Mknod => dir::mknod(ctx, &frame).await,
        Opcode::Symlink => dir::symlink(ctx, &frame).await,
        Opcode::Unlink => dir::unlink(ctx, &frame).await,
        Opcode::Rmdir => dir::rmdir(ctx, &frame).await,
        Opcode::Rename => rename::rename(ctx, &frame).await,
        Opcode::Link => rename::link(ctx, &frame).await,
        Opcode::Readdirplus => readdir::readdirplus(ctx, &frame).await,
        Opcode::Open => file::open(ctx, &frame).await,
        Opcode::Create => file::create(ctx, &frame).await,
        Opcode::Release => lock::release(ctx, &frame).await,
        Opcode::Flush => lock::flush(ctx, &frame).await,
        Opcode::Fsync => io::fsync(ctx, &frame).await,
        Opcode::Getlk => lock::getlk(ctx, &frame).await,
        Opcode::Setlk => lock::setlk(ctx, &frame).await,
        Opcode::Recalled => io::recalled(ctx, &frame).await,
        Opcode::Relinquish => io::relinquish(ctx, &frame).await,
        Opcode::Getxattr => xattr::getxattr(ctx, &frame).await,
        Opcode::Setxattr => xattr::setxattr(ctx, &frame).await,
        Opcode::Removexattr => xattr::removexattr(ctx, &frame).await,
        Opcode::Listxattr => xattr::listxattr(ctx, &frame).await,
        Opcode::MapWindow => dax::map_window(ctx, &frame).await,
        Opcode::UnmapWindow => dax::unmap_window(ctx, &frame).await,
        Opcode::Subscribe => subscribe(ctx, &frame).await,
        Opcode::Unsubscribe => unsubscribe(ctx, &frame).await,
        Opcode::Renew => renew(ctx, &frame).await,
        Opcode::Outcome => query_outcome(ctx, &frame).await,
        Opcode::Retire => retire(ctx, &frame).await,
        Opcode::Read | Opcode::Write | Opcode::Cancel | Opcode::Ping => Err(Errno::OPNOTSUPP),
    }
}

async fn subscribe(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    expect_request::<SubscribeRequest>(frame)?;
    if ctx.session.is_tombstoned() {
        return Err(Errno::NOENT);
    }
    let subscription = ctx
        .plane
        .state
        .subscribe_shares(
            ctx.session.id(),
            ctx.session.name().clone(),
            ctx.session.subpath().clone(),
        )
        .await
        .map_err(|_| Errno::NODEV)?;
    let (on_queued_tx, on_queued_rx) = tokio::sync::oneshot::channel();
    ctx.session
        .subscribe(ctx.session_conn_id, subscription, on_queued_rx)
        .await?;
    ctx.plane
        .coherence
        .subscribe(ctx.session.coherence_session())
        .await
        .map_err(voidport_coherence::CoherenceError::to_errno)?;
    let reply = FixedFrame::response(
        ctx.request_id,
        &SubscribeResponse {
            reserved: U32::ZERO,
        },
    )
    .map_err(|_| Errno::IO)?;
    Ok(FrameOutcome::FixedThen(reply, on_queued_tx))
}

async fn unsubscribe(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    expect_request::<UnsubscribeRequest>(frame)?;
    ctx.session.unsubscribe().await;
    ctx.plane
        .state
        .unsubscribe_shares(ctx.session.id())
        .or_trace("state actor stopped before unsubscribe_shares");
    ctx.plane
        .coherence
        .unsubscribe(ctx.session.coherence_session())
        .await
        .or_trace("coherence actor stopped before unsubscribe");
    ctx.reply(&UnsubscribeResponse {
        reserved: U32::ZERO,
    })
}

async fn renew(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    expect_request::<RenewRequest>(frame)?;
    let granted = ctx
        .plane
        .coherence
        .renew_window(ctx.session.coherence_session())
        .await
        .map_err(voidport_coherence::CoherenceError::to_errno)?;
    let (window_ns, period_ns) = Window::to_nanos(granted);
    ctx.reply(&RenewResponse {
        window_ns: U64::new(window_ns),
        period_ns: U64::new(period_ns),
    })
}

async fn wait_named_ended(ctx: &OpCtx<'_>, named: u64) -> Result<(), Errno> {
    let (mut ended_rx, my_close) = ctx
        .session
        .wait_connection_ended(ctx.session_conn_id, named)
        .await?;
    if let Some(mut close_rx) = my_close {
        tokio::select! {
            biased;
            res = ended_rx.wait_for(|ended| *ended) => {
                res.or_trace("ended watch dropped while waiting for connection");
                Ok(())
            }
            res = close_rx.wait_for(|closed| *closed) => {
                res.or_trace("close watch dropped while waiting for connection");
                Err(Errno::INTR)
            }
        }
    } else {
        ended_rx
            .wait_for(|ended| *ended)
            .await
            .or_trace("ended watch dropped while waiting for connection");
        Ok(())
    }
}

async fn query_outcome(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame
        .request::<OutcomeRequest>()
        .map_err(|_| Errno::INVAL)?;
    let named = req.body().connection_id.get();
    let asked = req.body().request_id.get();
    if named == ctx.session_conn_id {
        return Err(Errno::INVAL);
    }
    wait_named_ended(ctx, named).await?;
    let outcome = ctx.session.query_outcome(named, asked).await?;
    let (state, kept) = match outcome {
        RequestOutcome::NotStarted => (outcome_state::NOT_STARTED, None),
        RequestOutcome::Applied => (outcome_state::APPLIED, None),
        RequestOutcome::Replied(bytes) => (outcome_state::REPLIED, Some(bytes)),
    };
    let head_len = FrameWriter::response_len::<OutcomeResponse>(0);
    let extra = kept.as_ref().map_or(0, |b| piece::PIECE_LEN_LEN + b.len()) + piece::CLOSING_LEN;
    let mut out = try_vec_with_capacity(head_len + extra).map_err(|_| Errno::NOMEM)?;
    out.resize(head_len, 0);
    let written_head = FrameWriter::response(
        &mut out,
        &LIMITS,
        ctx.request_id,
        &OutcomeResponse {
            state: U32::new(state),
            reserved: U32::ZERO,
        },
    )
    .and_then(FrameWriter::finish)
    .map_err(|_| Errno::IO)?
    .len();
    out.truncate(written_head);
    if let Some(bytes) = kept {
        let len_prefix = piece::length(bytes.len()).map_err(|_| Errno::IO)?;
        out.extend_from_slice(&len_prefix);
        out.extend_from_slice(&bytes);
    }
    out.extend_from_slice(&Closing::done(false).encode());
    Ok(FrameOutcome::Reply(out))
}

async fn retire(ctx: &OpCtx<'_>, frame: &Frame<'_>) -> Result<FrameOutcome, Errno> {
    let req = frame.request::<RetireRequest>().map_err(|_| Errno::INVAL)?;
    let named = req.body().connection_id.get();
    if named == ctx.session_conn_id {
        return Err(Errno::INVAL);
    }
    match wait_named_ended(ctx, named).await {
        Ok(()) | Err(Errno::STALE) => {}
        Err(err) => return Err(err),
    }
    ctx.session.retire_connection(named).await;
    ctx.reply(&RetireResponse {
        reserved: U32::ZERO,
    })
}

pub async fn strip_privileged_bits(
    ctx: &OpCtx<'_>,
    pin: crate::data::descriptor_budget::PinId,
    identity: voidport_host::NodeIdentity,
    reason: voidport_host::metadata::StripReason,
    mode_before: u32,
) -> Result<(), Errno> {
    strip_privileged_with(
        &ctx.plane.budget,
        &ctx.plane.metadata,
        ctx.session,
        pin,
        identity,
        reason,
        mode_before,
    )
    .await
}

pub async fn strip_privileged_with(
    budget: &crate::data::descriptor_budget::DescriptorBudget,
    metadata: &crate::data::metadata::MetadataHandle,
    session: &SessionHandle,
    pin: crate::data::descriptor_budget::PinId,
    identity: voidport_host::NodeIdentity,
    reason: voidport_host::metadata::StripReason,
    mode_before: u32,
) -> Result<(), Errno> {
    let locators: Vec<voidport_host::HostLocator> = budget
        .snapshot_paths(pin)
        .await
        .map(|(_, paths)| paths.iter().map(voidport_host::HostLocator::of).collect())
        .unwrap_or_default();
    match metadata
        .strip_privileged(
            session.name().clone(),
            identity,
            locators,
            reason,
            mode_before,
        )
        .await
    {
        Ok(_) | Err(voidport_host::metadata::MetadataError::Retired) => Ok(()),
        Err(voidport_host::metadata::MetadataError::Oom(_)) => Err(Errno::NOMEM),
        Err(_) => Err(Errno::IO),
    }
}

pub fn apply_mode_with_floor(
    fd: BorrowedFd<'_>,
    kind: voidport_host::FileKind,
    delivered: u32,
) -> Result<(), Errno> {
    let (actual_host, vmode) = voidport_host::metadata::host_mode_with_owner_floor(kind, delivered);
    voidport_host::chmod_fd(fd, Mode::from_bits_truncate(actual_host))?;
    if let Some(virtual_bits) = vmode {
        match voidport_host::metadata::XattrMetadataStore::write_virtual_mode(
            fd,
            Some(virtual_bits),
        ) {
            Ok(()) => Ok(()),
            Err(Errno::OPNOTSUPP) => voidport_host::chmod_fd(
                fd,
                Mode::from_bits_truncate(voidport_host::metadata::host_mode(delivered)),
            ),
            Err(err) => Err(err),
        }
    } else {
        if let Err(err) = voidport_host::metadata::XattrMetadataStore::write_virtual_mode(fd, None)
            && err != Errno::OPNOTSUPP
        {
            return Err(err);
        }
        Ok(())
    }
}
