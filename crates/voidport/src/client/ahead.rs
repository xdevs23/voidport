//! The two reads of [`Client::read`] that use a stream: the one that starts it
//! and the one that reads from it.

use rustix::io::Errno;
use voidport_proto::opcode::Opcode;
use voidport_proto::ops::file::ReadInto;
use voidport_session::ahead::Positioned;
use voidport_session::interrupt::Ending;
use voidport_session::replay::OpenFlags;

use super::connection::ahead::{AheadStream, Taken};
use super::connection::{Data, Destination as _};
use super::exchange::Cutoff;
use super::ops::{ReadMode, ReadReply, read_outcome};
use super::streams::StreamReturn;
use super::{Client, Interrupted, Origin, Streamed};

impl Client {
    pub(super) async fn start_stream(
        &self,
        origin: Origin<'_>,
        mut returning: StreamReturn<'_>,
        into: ReadInto,
        data: Data,
    ) -> Result<(Data, Result<Streamed, Errno>), Interrupted> {
        let at = returning.at;
        let next = at.offset.checked_add(remaining(&data));
        let (data, answered) = self
            .read_request(origin, at, ReadMode::Ahead, into, data)
            .await?;
        let outcome = match read_outcome(answered) {
            Ok(ReadReply::Closed(streamed)) => Ok(streamed),
            Ok(ReadReply::Parked(stream)) => {
                returning.open = next.map(|next| Positioned { next, stream });
                Ok(Streamed::MORE)
            }
            Err(errno) => Err(errno),
        };
        Ok((data, outcome))
    }

    /// An interrupt raised before the read reads from the stream leaves the
    /// stream unchanged, and one raised while the read reads from it ends the
    /// stream.
    pub(super) async fn take(
        &self,
        origin: Origin<'_>,
        mut returning: StreamReturn<'_>,
        stream: AheadStream,
        into: ReadInto,
        data: Data,
    ) -> Result<(Data, Result<Streamed, Errno>), Interrupted> {
        let at = returning.at;
        let mut cutoff = Cutoff::of(origin.interrupt, Opcode::Read, OpenFlags::NONE);
        if cutoff.raised() {
            returning.open = Some(Positioned {
                next: at.offset,
                stream,
            });
            return Ok((data, Err(Errno::INTR)));
        }
        let before = data.filled().len();
        let next = at.offset.checked_add(remaining(&data));
        let taking = stream.take(data);
        tokio::pin!(taking);
        let (mut data, taken) = match cutoff.race(taking.as_mut()).await {
            Ok(taken) => taken,
            Err(_) if cutoff.ending() == Some(Ending::AnswerNow) => return Err(Interrupted),
            Err(taking) => taking.await,
        };
        match taken {
            Taken::Full(stream) => {
                returning.open = next.map(|next| Positioned { next, stream });
                Ok((data, Ok(Streamed::MORE)))
            }
            Taken::Closed(closing) if closing.exhausted || data.filled().len() > before => {
                Ok((data, Ok(Streamed::of(closing))))
            }
            Taken::Closed(_) => self.read_plain(origin, at, into, data).await,
            Taken::Lost => {
                data.restart();
                self.read_plain(origin, at, into, data).await
            }
        }
    }
}

fn remaining(data: &Data) -> u64 {
    u64::try_from(data.remaining()).unwrap_or(u64::MAX)
}
