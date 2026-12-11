use voidport_proto::opcode::Opcode;

use crate::owed::setlk_leaves_lock;
use crate::replay::OpenFlags;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptClass {
    NeverCutShort,
    CutShort(Ending),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ending {
    AnswerNow,
    CancelAndWait,
}

#[must_use]
pub fn of(opcode: Opcode, open: OpenFlags) -> InterruptClass {
    match opcode {
        Opcode::Lookup
        | Opcode::Getattr
        | Opcode::Readlink
        | Opcode::Read
        | Opcode::Statfs
        | Opcode::Readdirplus
        | Opcode::Getxattr
        | Opcode::Listxattr
        | Opcode::Getlk => InterruptClass::CutShort(Ending::AnswerNow),
        Opcode::Open => {
            if open.intersects(OpenFlags::MUTATING) {
                InterruptClass::CutShort(Ending::CancelAndWait)
            } else {
                InterruptClass::CutShort(Ending::AnswerNow)
            }
        }
        Opcode::Setattr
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
        | Opcode::Setxattr
        | Opcode::Removexattr
        | Opcode::Setlk => InterruptClass::CutShort(Ending::CancelAndWait),
        Opcode::Flush
        | Opcode::Release
        | Opcode::Hello
        | Opcode::Forget
        | Opcode::Subscribe
        | Opcode::Unsubscribe
        | Opcode::Outcome
        | Opcode::Retire
        | Opcode::Recalled
        | Opcode::Renew
        | Opcode::Cancel
        | Opcode::Relinquish
        | Opcode::Ping
        | Opcode::MapWindow
        | Opcode::UnmapWindow => InterruptClass::NeverCutShort,
    }
}

#[must_use]
pub const fn setlk_cut_short(lock_type: u32) -> bool {
    setlk_leaves_lock(lock_type)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_open_waits_for_its_answer_only_when_it_changes_the_file() {
        assert_eq!(
            of(Opcode::Open, OpenFlags::APPEND),
            InterruptClass::CutShort(Ending::AnswerNow)
        );
        for changing in [OpenFlags::CREATE, OpenFlags::TRUNCATE] {
            assert_eq!(
                of(Opcode::Open, changing.union(OpenFlags::APPEND)),
                InterruptClass::CutShort(Ending::CancelAndWait)
            );
        }
    }
}
