use voidport_proto::opcode::Opcode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Replay {
    Idempotent,
    Once,
    Moot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    Written,
    Queued,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Resend,
    Fail,
    Moot,
}

impl Replay {
    #[must_use]
    pub(crate) fn decide(self, sent: Sent) -> Decision {
        match (self, sent) {
            (Self::Moot, _) => Decision::Moot,
            (_, Sent::Queued) | (Self::Idempotent, Sent::Written) => Decision::Resend,
            (Self::Once, Sent::Written) => Decision::Fail,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OpenFlags(u8);

impl OpenFlags {
    pub const NONE: Self = Self(0);
    pub const CREATE: Self = Self(1 << 0);
    pub const EXCLUSIVE: Self = Self(1 << 1);
    pub const TRUNCATE: Self = Self(1 << 2);
    pub const APPEND: Self = Self(1 << 3);

    pub(crate) const MUTATING: Self = Self(Self::CREATE.0 | Self::EXCLUSIVE.0 | Self::TRUNCATE.0);

    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    #[must_use]
    pub(crate) const fn intersects(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
}

#[must_use]
pub fn of(opcode: Opcode, open: OpenFlags) -> Replay {
    match opcode {
        Opcode::Lookup
        | Opcode::Getattr
        | Opcode::Readlink
        | Opcode::Read
        | Opcode::Statfs
        | Opcode::Readdirplus
        | Opcode::Getxattr
        | Opcode::Listxattr
        | Opcode::Getlk
        | Opcode::Subscribe
        | Opcode::Unsubscribe
        | Opcode::Outcome
        | Opcode::Retire
        | Opcode::Renew
        | Opcode::MapWindow => Replay::Idempotent,
        Opcode::Open => {
            if open.intersects(OpenFlags::MUTATING) {
                Replay::Once
            } else {
                Replay::Idempotent
            }
        }
        Opcode::Release
        | Opcode::Forget
        | Opcode::Recalled
        | Opcode::Cancel
        | Opcode::Relinquish
        | Opcode::Ping
        | Opcode::UnmapWindow => Replay::Moot,
        Opcode::Hello
        | Opcode::Setattr
        | Opcode::Symlink
        | Opcode::Mkdir
        | Opcode::Mknod
        | Opcode::Unlink
        | Opcode::Rmdir
        | Opcode::Rename
        | Opcode::Link
        | Opcode::Create
        | Opcode::Write
        | Opcode::Fsync
        | Opcode::Flush
        | Opcode::Setxattr
        | Opcode::Removexattr
        | Opcode::Setlk => Replay::Once,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle {
    Resend,
    Ask,
}

#[must_use]
pub fn settle(opcode: Opcode) -> Settle {
    match opcode {
        Opcode::Getattr
        | Opcode::Readlink
        | Opcode::Read
        | Opcode::Statfs
        | Opcode::Getxattr
        | Opcode::Listxattr
        | Opcode::Getlk
        | Opcode::Subscribe
        | Opcode::Unsubscribe
        | Opcode::Outcome
        | Opcode::Retire
        | Opcode::Recalled
        | Opcode::Cancel
        | Opcode::Relinquish
        | Opcode::Ping
        | Opcode::Renew
        | Opcode::MapWindow
        | Opcode::UnmapWindow => Settle::Resend,
        Opcode::Hello
        | Opcode::Lookup
        | Opcode::Open
        | Opcode::Readdirplus
        | Opcode::Release
        | Opcode::Forget
        | Opcode::Setattr
        | Opcode::Symlink
        | Opcode::Mkdir
        | Opcode::Mknod
        | Opcode::Unlink
        | Opcode::Rmdir
        | Opcode::Rename
        | Opcode::Link
        | Opcode::Create
        | Opcode::Write
        | Opcode::Fsync
        | Opcode::Flush
        | Opcode::Setxattr
        | Opcode::Removexattr
        | Opcode::Setlk => Settle::Ask,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_connection_of_a_live_session_is_settled_by_asking() {
        for resend in [
            Opcode::Getattr,
            Opcode::Readlink,
            Opcode::Read,
            Opcode::Statfs,
            Opcode::Getxattr,
            Opcode::Listxattr,
            Opcode::Getlk,
            Opcode::Subscribe,
            Opcode::Unsubscribe,
            Opcode::Outcome,
            Opcode::Retire,
            Opcode::Renew,
        ] {
            assert_eq!(settle(resend), Settle::Resend, "{resend}");
            assert_eq!(of(resend, OpenFlags::NONE), Replay::Idempotent, "{resend}");
        }
        for asked in [Opcode::Lookup, Opcode::Open, Opcode::Readdirplus] {
            assert_eq!(settle(asked), Settle::Ask, "{asked}");
            assert_eq!(of(asked, OpenFlags::NONE), Replay::Idempotent, "{asked}");
        }
        for asked in [Opcode::Release, Opcode::Forget] {
            assert_eq!(settle(asked), Settle::Ask, "{asked}");
            assert_eq!(of(asked, OpenFlags::NONE), Replay::Moot, "{asked}");
        }
        for resent in [
            Opcode::Recalled,
            Opcode::Cancel,
            Opcode::Relinquish,
            Opcode::Ping,
        ] {
            assert_eq!(settle(resent), Settle::Resend, "{resent}");
            assert_eq!(of(resent, OpenFlags::NONE), Replay::Moot, "{resent}");
        }
        for opcode in Opcode::ALL {
            if of(opcode, OpenFlags::NONE) == Replay::Once {
                assert_eq!(settle(opcode), Settle::Ask, "every mutation: {opcode}");
            }
        }
    }

    #[test]
    fn the_replay_discipline_is_the_contracts() {
        assert_eq!(
            Replay::Idempotent.decide(Sent::Queued),
            Decision::Resend,
            "a queued idempotent request is sent as it is"
        );
        assert_eq!(
            Replay::Once.decide(Sent::Queued),
            Decision::Resend,
            "a queued mutation cannot have been applied, so it is sent as it is"
        );
        assert_eq!(Replay::Idempotent.decide(Sent::Written), Decision::Resend);
        assert_eq!(
            Replay::Once.decide(Sent::Written),
            Decision::Fail,
            "a written mutation must not risk a second application"
        );
        assert_eq!(Replay::Moot.decide(Sent::Written), Decision::Moot);
        assert_eq!(Replay::Moot.decide(Sent::Queued), Decision::Moot);
    }

    #[test]
    fn only_an_open_that_creates_or_truncates_is_a_mutation() {
        assert_eq!(of(Opcode::Open, OpenFlags::NONE), Replay::Idempotent);
        assert_eq!(
            of(Opcode::Open, OpenFlags::APPEND),
            Replay::Idempotent,
            "appending is a property of the handle, not a change to the file"
        );
        for mutating in [OpenFlags::CREATE, OpenFlags::EXCLUSIVE, OpenFlags::TRUNCATE] {
            assert_eq!(
                of(Opcode::Open, OpenFlags::APPEND.union(mutating)),
                Replay::Once,
                "{mutating:?} makes an open a mutation"
            );
        }
    }

    #[test]
    fn the_reads_are_idempotent_and_the_mutations_are_not() {
        for idempotent in [
            Opcode::Lookup,
            Opcode::Getattr,
            Opcode::Readlink,
            Opcode::Read,
            Opcode::Statfs,
            Opcode::Readdirplus,
            Opcode::Getxattr,
            Opcode::Listxattr,
            Opcode::Getlk,
            Opcode::Subscribe,
            Opcode::Unsubscribe,
            Opcode::Outcome,
            Opcode::Retire,
            Opcode::Renew,
        ] {
            assert_eq!(
                of(idempotent, OpenFlags::NONE),
                Replay::Idempotent,
                "{idempotent}"
            );
        }
        for once in [
            Opcode::Hello,
            Opcode::Setattr,
            Opcode::Symlink,
            Opcode::Mkdir,
            Opcode::Mknod,
            Opcode::Unlink,
            Opcode::Rmdir,
            Opcode::Rename,
            Opcode::Link,
            Opcode::Create,
            Opcode::Write,
            Opcode::Fsync,
            Opcode::Flush,
            Opcode::Setxattr,
            Opcode::Removexattr,
            Opcode::Setlk,
        ] {
            assert_eq!(of(once, OpenFlags::NONE), Replay::Once, "{once}");
        }
        for moot in [Opcode::Release, Opcode::Forget] {
            assert_eq!(of(moot, OpenFlags::NONE), Replay::Moot, "{moot}");
        }
    }
}
