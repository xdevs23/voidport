// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::prelude::*;
use voidport_proto::ops::dir::EntryType;

/// The function of the VFS that receives each entry of a listing, and returns
/// whether it accepted it.
type Actor = unsafe extern "C" fn(
    *mut bindings::dir_context,
    *const c_char,
    c_int,
    bindings::loff_t,
    u64,
    c_uint,
) -> bool;

/// A listing of an open directory into the context of the VFS that receives
/// its entries.
pub(crate) struct Listing {
    directory: *mut bindings::dentry,
    ctx: *mut bindings::dir_context,
    actor: Actor,
}

impl Listing {
    /// Fails for a context without a function that receives the entries,
    /// which the VFS always sets.
    ///
    /// # Safety
    ///
    /// `file` is an open directory, and `ctx` the context of its listing,
    /// both live for as long as the value.
    pub(crate) unsafe fn new(
        file: *mut bindings::file,
        ctx: *mut bindings::dir_context,
    ) -> Result<Self> {
        // SAFETY: `ctx` is live, as the caller ensures.
        let Some(actor) = (unsafe { (*ctx).actor }) else {
            // SAFETY: a warning needs no context.
            unsafe { bindings::WARN_ON(true) };
            return Err(EINVAL);
        };
        Ok(Self {
            // SAFETY: `file` is live, as the caller ensures.
            directory: unsafe { (*file).__bindgen_anon_1.f_path.dentry },
            ctx,
            actor,
        })
    }

    /// The position the listing resumes at.
    pub(crate) fn position(&self) -> bindings::loff_t {
        // SAFETY: the context is live.
        unsafe { (*self.ctx).pos }
    }

    pub(crate) fn set_position(&mut self, position: bindings::loff_t) {
        // SAFETY: the context is live, and the listing owns its position.
        unsafe { (*self.ctx).pos = position };
    }

    /// Emits `.` and `..` at positions 0 and 1, as `dir_emit_dots` does, and
    /// returns whether the context accepted every entry it was given.
    pub(crate) fn emit_dots(&mut self) -> Result<bool> {
        if self.position() == 0 {
            // SAFETY: the directory of a live file is live, and so is its
            // inode.
            let ino = unsafe { (*(*self.directory).d_inode).i_ino };
            if !self.pass(
                b".",
                crate::compat::listed_inode_number(ino),
                bindings::DT_DIR,
            )? {
                return Ok(false);
            }
            self.set_position(1);
        }
        if self.position() == 1 {
            // SAFETY: the directory of a live file is live.
            let parent = unsafe { bindings::d_parent_ino(self.directory) };
            let parent = u64::try_from(parent).map_err(|_| EOVERFLOW)?;
            if !self.pass(b"..", parent, bindings::DT_DIR)? {
                return Ok(false);
            }
            self.set_position(2);
        }
        Ok(true)
    }

    /// Emits the entry `name` of `kind`, as `dir_emit` does, and returns
    /// whether the context accepted it.
    pub(crate) fn emit(&mut self, name: &[u8], ino: u64, kind: EntryType) -> Result<bool> {
        // SAFETY: the context is live.
        let mask = bindings::S_DT_MASK | unsafe { (*self.ctx).dt_flags_mask };
        self.pass(name, ino, dirent_type(kind) & mask)
    }

    /// Passes the entry `name` to the actor of the context, and returns
    /// whether the actor accepted it.
    fn pass(&mut self, name: &[u8], ino: u64, kind: c_uint) -> Result<bool> {
        let len = c_int::try_from(name.len()).map_err(|_| EOVERFLOW)?;
        // SAFETY: the context is live, and the actor reads the `len` bytes of
        // the name during the call.
        Ok(unsafe {
            (self.actor)(
                self.ctx,
                name.as_ptr().cast(),
                len,
                (*self.ctx).pos,
                ino,
                kind,
            )
        })
    }
}

/// The `DT_` type of a directory entry of `kind`.
fn dirent_type(kind: EntryType) -> c_uint {
    match kind {
        EntryType::Unknown => bindings::DT_UNKNOWN,
        EntryType::Fifo => bindings::DT_FIFO,
        EntryType::Character => bindings::DT_CHR,
        EntryType::Directory => bindings::DT_DIR,
        EntryType::Block => bindings::DT_BLK,
        EntryType::Regular => bindings::DT_REG,
        EntryType::Symlink => bindings::DT_LNK,
        EntryType::Socket => bindings::DT_SOCK,
    }
}
