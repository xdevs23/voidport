// SPDX-License-Identifier: GPL-2.0

use kernel::bindings;
use kernel::error::to_result;
use kernel::prelude::*;
use kernel::rbtree::{RBTree, RBTreeNode};
use kernel::sync::atomic::{Acquire, Atomic, Full, Relaxed, Release};
use kernel::sync::{new_mutex, new_spinlock, Mutex, SpinLock};
use voidport_proto::attr::{Attr, Timespec};
use voidport_proto::ops::recall::Grants;
use voidport_session::cache::{self, Attributes, Contents, Presented};
use voidport_session::metadata;

use crate::ahead::Streams;
use crate::cleanup::Cleanup;
use crate::grants::kept::{KeptAttributes, KeptName};
use crate::handle::Writers;
use crate::inode::{Inode, Timestamp};
use crate::inode_kind::SupportedKind;
use crate::inodes::{Inodes, Scope};
use crate::mapping::Tag;
use crate::mount::Mount;
use crate::rwsem::{Hold, Locked};
use crate::session::Session;
use crate::wire::Caller;
use crate::xattr::kept::KeptXattrs;
use crate::{aops, file_ops, inode_ops};

pub(crate) const ROOT_NODE_ID: u64 = voidport_session::handshake::ROOT_NODE_ID;

#[pin_data]
pub(crate) struct Node {
    node_id: u64,
    generation: u64,
    kind: SupportedKind,
    lookup: Atomic<u64>,
    written_at: Atomic<u64>,
    pages_leased_epoch: Atomic<u64>,
    size_doubted_at: Atomic<u64>,
    size_confirmed_at: Atomic<u64>,
    #[pin]
    shared_maps: Mutex<SharedMaps>,
    uncached_maps: Atomic<u64>,
    uncached_gen: Atomic<u64>,
    attributes: KeptAttributes,
    #[pin]
    attr_lock: SpinLock<()>,
    named: KeptName,
    #[pin]
    xattrs: KeptXattrs,
    #[pin]
    flushes: Mutex<RBTree<u64, KBox<Cleanup>>>,
    #[pin]
    writers: Writers,
    #[pin]
    streams: Streams,
}

impl Node {
    fn new(node_id: u64, generation: u64, kind: SupportedKind) -> impl PinInit<Self> {
        pin_init!(Self {
            node_id,
            generation,
            kind,
            lookup: Atomic::new(0),
            written_at: Atomic::new(0),
            pages_leased_epoch: Atomic::new(0),
            size_doubted_at: Atomic::new(0),
            size_confirmed_at: Atomic::new(0),
            shared_maps <- new_mutex!(
                SharedMaps { dax: 0, pagecache: 0 },
                "voidport::shared_maps"
            ),
            uncached_maps: Atomic::new(0),
            uncached_gen: Atomic::new(0),
            attributes: KeptAttributes::new(),
            attr_lock <- new_spinlock!((), "voidport::attr_lock"),
            named: KeptName::new(),
            xattrs <- KeptXattrs::new(),
            flushes <- new_mutex!(RBTree::new(), "voidport::flushes"),
            writers <- Writers::new(),
            streams <- Streams::new(),
        })
    }

    fn admit(&self) {
        self.lookup.fetch_add(1, Relaxed);
    }
}

/// # Safety
///
/// `sb` must be a live voidport superblock whose `s_fs_info` was set by
/// `fill_super` and not yet cleared.
pub(crate) unsafe fn mount_of(sb: *mut bindings::super_block) -> &'static Mount {
    // SAFETY: the caller promises `sb` is a live voidport superblock; its
    // `s_fs_info` is the mount `fill_super` stored, valid for the
    // superblock's life.
    unsafe { &*((*sb).s_fs_info as *const Mount) }
}

/// # Safety
///
/// `inode` must be a live inode of a live voidport superblock.
pub(crate) unsafe fn inode_mount(inode: *mut bindings::inode) -> &'static Mount {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { mount_of((*inode).i_sb) }
}

/// # Safety
///
/// As for [`mount_of`].
pub(crate) unsafe fn session_of(sb: *mut bindings::super_block) -> &'static Session {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { &mount_of(sb).session }
}

/// # Safety
///
/// `inode` must be a live voidport inode whose `i_private` has been set.
unsafe fn node_of(inode: *mut bindings::inode) -> &'static Node {
    // SAFETY: the caller promises `inode` is an initialised voidport inode,
    // whose `i_private` is the `Node` box `admit` stored.
    unsafe { &*((*inode).i_private as *const Node) }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn id_of(inode: *mut bindings::inode) -> u64 {
    // SAFETY: the caller promises initialized private state.
    unsafe { node_of(inode).node_id }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn session_and_id(inode: *mut bindings::inode) -> (&'static Session, u64) {
    // SAFETY: the caller promises a live, initialized inode, whose superblock
    // is live with it.
    unsafe { (session_of((*inode).i_sb), id_of(inode)) }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn writers(inode: *mut bindings::inode) -> &'static Writers {
    // SAFETY: the caller promises initialized private state.
    unsafe { &node_of(inode).writers }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn streams(inode: *mut bindings::inode) -> &'static Streams {
    // SAFETY: the caller promises initialized private state.
    unsafe { &node_of(inode).streams }
}

pub(crate) fn drop_contents(inodes: &Inodes, scope: Scope, drop_pages: impl FnOnce()) {
    inodes.each(scope, |inode| {
        // SAFETY: `each` passes live inodes of the registry.
        unsafe {
            clear_pages_leased(inode);
            doubt_size(inode);
            node_of(inode).streams.end();
        }
    });
    drop_pages();
    inodes.each(scope, |inode| {
        // SAFETY: as above.
        unsafe { node_of(inode).streams.end() }
    });
}

/// # Safety
///
/// `inode` is a live, initialised voidport inode, whose invalidate lock the
/// caller holds exclusively, so no fill of its page cache runs meanwhile.
pub(crate) unsafe fn invalidate_pages(inode: *mut bindings::inode) -> Result {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { invalidate_page_range(inode, 0, c_ulong::MAX) }
}

/// # Safety
///
/// As [`invalidate_pages`].
pub(crate) unsafe fn invalidate_page_range(
    inode: *mut bindings::inode,
    first: c_ulong,
    last: c_ulong,
) -> Result {
    // SAFETY: the caller promises a live, initialised inode.
    let streams = unsafe { &node_of(inode).streams };
    streams.end();
    // SAFETY: as above, and the mapping lives as long as the inode.
    let dropped = to_result(unsafe {
        bindings::invalidate_inode_pages2_range((*inode).i_mapping, first, last)
    });
    streams.end();
    dropped
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn kind_of(inode: *mut bindings::inode) -> SupportedKind {
    // SAFETY: the caller promises initialized private state.
    unsafe { node_of(inode).kind }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn kept_attributes(inode: *mut bindings::inode) -> &'static KeptAttributes {
    // SAFETY: the caller promises initialized private state.
    unsafe { &node_of(inode).attributes }
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn drop_kept_attributes(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialized voidport inode.
    let (mount, node) = unsafe { (inode_mount(inode), node_of(inode)) };
    mount.grants.kept().drop_inode_attributes(&node.attributes);
}

/// # Safety
/// `inode` must carry initialized voidport private state.
pub(crate) unsafe fn kept_name(inode: *mut bindings::inode) -> &'static KeptName {
    // SAFETY: the caller promises initialized private state.
    unsafe { &node_of(inode).named }
}

/// # Safety
/// `inode` must carry initialized voidport private state.
pub(crate) unsafe fn kept_xattrs(
    inode: *mut bindings::inode,
) -> (u64, &'static KeptName, &'static KeptXattrs) {
    // SAFETY: the caller promises initialized private state.
    let node = unsafe { node_of(inode) };
    (node.node_id, &node.named, &node.xattrs)
}

/// # Safety
/// `inode` must carry initialized voidport private state.
pub(crate) unsafe fn matches_entry(inode: *mut bindings::inode, id: u64, generation: u64) -> bool {
    // SAFETY: the caller promises initialized private state.
    let node = unsafe { node_of(inode) };
    node.node_id == id && node.generation == generation
}

struct Key {
    node_id: u64,
    generation: u64,
    storage: Option<Pin<KBox<Node>>>,
}

unsafe extern "C" fn test(inode: *mut bindings::inode, data: *mut c_void) -> c_int {
    // SAFETY: the key outlives iget; `set` publishes private state before the
    // inode is hashed. `destroy` frees that state only after hash removal.
    unsafe {
        let key = &*data.cast::<Key>();
        c_int::from(matches_entry(inode, key.node_id, key.generation))
    }
}

unsafe extern "C" fn set(inode: *mut bindings::inode, data: *mut c_void) -> c_int {
    // SAFETY: iget supplies its exclusive fresh inode and our live key.
    unsafe {
        let key = &mut *data.cast::<Key>();
        let Some(storage) = key.storage.take() else {
            return EIO.to_errno();
        };
        (*inode).i_private = KBox::into_raw(Pin::into_inner_unchecked(storage)).cast::<c_void>();
    }
    0
}

/// # Safety
///
/// `sb` must be a live voidport superblock.
pub(crate) unsafe fn iget(
    sb: *mut bindings::super_block,
    node_id: u64,
    generation: u64,
    attr: &Attr,
    sent_at: u64,
    attr_grant: Option<(Grants, u64)>,
) -> Result<*mut bindings::inode> {
    let kind = SupportedKind::of_mode(attr.mode.get())
        .ok_or(Error::from_errno(-(bindings::EOPNOTSUPP as c_int)))?;
    let _scope = crate::task::NoFsScope::enter();
    let mut key = Key {
        node_id,
        generation,
        storage: Some(KBox::pin_init(
            Node::new(node_id, generation, kind),
            GFP_KERNEL,
        )?),
    };
    let hash = node_id ^ generation.rotate_left(32);
    // SAFETY: `sb` is a live superblock; the callbacks publish and compare the
    // complete identity, and the key outlives the call.
    let inode = unsafe {
        bindings::iget5_locked(
            sb,
            hash,
            Some(test),
            Some(set),
            core::ptr::from_mut(&mut key).cast::<c_void>(),
        )
    };
    if inode.is_null() {
        return Err(ENOMEM);
    }
    // SAFETY: `iget5_locked` returned a valid, referenced inode.
    if unsafe { Inode::from_raw(inode) }.is_new() {
        match init_new(inode, attr, sent_at, kind, attr_grant) {
            Ok(()) => {
                // SAFETY: the inode is the fresh one this call is
                // initialising, now fully set up.
                unsafe { bindings::unlock_new_inode(inode) };
            }
            Err(error) => {
                // SAFETY: undoes the get and marks the inode bad, the standard
                // failure for a fresh inode that could not be initialised.
                // Its lookup count is still zero: the reply's admission is
                // the caller's to give back, not the failed inode's.
                unsafe { bindings::iget_failed(inode) };
                return Err(error);
            }
        }
    } else {
        // SAFETY: iget waited for initialization, which may have failed.
        // Reject a bad inode before touching attributes or private state.
        if unsafe { bindings::is_bad_inode(inode) || (*inode).i_private.is_null() } {
            // SAFETY: return the reference iget supplied; no admission moved.
            unsafe { bindings::iput(inode) };
            return Err(EIO);
        }
        // SAFETY: an initialized existing inode; count this reply's lookup.
        unsafe {
            let shown = match show_attr(inode, attr, sent_at) {
                Ok(shown) => shown,
                Err(error) => {
                    bindings::iput(inode);
                    return Err(error);
                }
            };
            keep_attr(inode, shown, attr_grant);
            node_of(inode).admit();
        }
    }
    Ok(inode)
}

fn init_new(
    inode: *mut bindings::inode,
    attr: &Attr,
    sent_at: u64,
    kind: SupportedKind,
    attr_grant: Option<(Grants, u64)>,
) -> Result {
    // SAFETY: `set` installed private state; the inode remains exclusively
    // ours until unlock. The admission transfers only after setup succeeds.
    // The eviction of an inode that failed here forgets it in the registry.
    unsafe {
        let shown = show_attr(inode, attr, sent_at)?;
        let node = node_of(inode);
        inode_mount(inode).inodes.admit(node.node_id, inode)?;
        keep_attr(inode, shown, attr_grant);
        (*inode).i_flags |= bindings::S_NOATIME | bindings::S_NOCMTIME;
        Inode::from_raw(inode).uncache_acls();
        wire_type(inode, kind);
        node.admit();
    }
    Ok(())
}

/// # Safety
///
/// `inode` must be a live, admitted voidport inode.
unsafe fn keep_attr(inode: *mut bindings::inode, shown: bool, attr_grant: Option<(Grants, u64)>) {
    if let (true, Some((grants, epoch))) = (shown, attr_grant) {
        // SAFETY: the caller promises a live, admitted voidport inode.
        unsafe {
            inode_mount(inode).grants.kept().keep_attributes(
                &node_of(inode).attributes,
                grants,
                epoch,
            );
        }
    }
}

/// # Safety
///
/// `inode` must be a fresh inode this task exclusively holds, with its mode
/// and device number set.
unsafe fn wire_type(inode: *mut bindings::inode, kind: SupportedKind) {
    // SAFETY: the caller holds the fresh inode exclusively; the operation
    // tables are `'static`. Symlinks have get_link and no open-file operations.
    // A FIFO, a socket or a device opens in the guest, as a local pipe,
    // socket or device, so its file operations are the kernel's own.
    unsafe {
        match kind {
            SupportedKind::Directory => {
                (*inode).i_op = inode_ops::DIR_INODE_OPS.get();
                (*inode).__bindgen_anon_3.i_fop = file_ops::DIR_FILE_OPS.get();
            }
            SupportedKind::Symlink => {
                (*inode).i_op = inode_ops::SYMLINK_INODE_OPS.get();
            }
            SupportedKind::Regular => {
                (*inode).i_op = inode_ops::FILE_INODE_OPS.get();
                (*inode).__bindgen_anon_3.i_fop = file_ops::FILE_FILE_OPS.get();
                (*(*inode).i_mapping).a_ops = aops::DATA_AOPS.get();
            }
            SupportedKind::Fifo
            | SupportedKind::Socket
            | SupportedKind::CharDevice
            | SupportedKind::BlockDevice => {
                (*inode).i_op = inode_ops::SPECIAL_INODE_OPS.get();
                bindings::init_special_inode(inode, (*inode).i_mode, (*inode).i_rdev);
            }
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Mode {
    bits: bindings::umode_t,
}

impl Mode {
    fn new(mode: u32) -> core::result::Result<Self, crate::session::ExtractError> {
        let bits = bindings::umode_t::try_from(mode)
            .map_err(|_| crate::session::ExtractError::Local(EOVERFLOW))?;
        SupportedKind::of_mode(mode).ok_or(crate::session::ExtractError::Local(
            Error::from_errno(-(bindings::EOPNOTSUPP as c_int)),
        ))?;
        Ok(Self { bits })
    }

    fn presented(self, mask_privileged: bool) -> bindings::umode_t {
        const PRIVILEGED: bindings::umode_t = metadata::PRIVILEGED as bindings::umode_t;
        if mask_privileged {
            self.bits & !PRIVILEGED
        } else {
            self.bits
        }
    }
}

pub(crate) fn validate_attr(
    attr: &Attr,
) -> core::result::Result<(Mode, bindings::kuid_t, bindings::kgid_t), crate::session::ExtractError>
{
    let (uid, gid) = validate_times_and_ids(attr)?;
    let mode = Mode::new(attr.mode.get())?;
    Ok((mode, uid, gid))
}

pub(crate) fn validate_listed_attr(
    attr: &Attr,
) -> core::result::Result<Option<SupportedKind>, crate::session::ExtractError> {
    validate_times_and_ids(attr)?;
    let mode = attr.mode.get();
    bindings::umode_t::try_from(mode)
        .map_err(|_| crate::session::ExtractError::Local(EOVERFLOW))?;
    Ok(SupportedKind::of_mode(mode))
}

fn validate_times_and_ids(
    attr: &Attr,
) -> core::result::Result<(bindings::kuid_t, bindings::kgid_t), crate::session::ExtractError> {
    attr.atime.validate()?;
    attr.mtime.validate()?;
    attr.ctime.validate()?;
    // SAFETY: the initial namespace has kernel lifetime; conversion only reads
    // its identity mappings and does not change inode or namespace state.
    let (uid, gid) = unsafe {
        (
            bindings::make_kuid(&raw mut bindings::init_user_ns, attr.uid.get()),
            bindings::make_kgid(&raw mut bindings::init_user_ns, attr.gid.get()),
        )
    };
    if uid.val == u32::MAX || gid.val == u32::MAX {
        return Err(crate::session::ExtractError::Local(EOVERFLOW));
    }
    Ok((uid, gid))
}

/// # Safety
///
/// `inode` must be a live voidport inode whose `i_private` has been set.
pub(crate) unsafe fn apply_attr(inode: *mut bindings::inode, attr: &Attr, sent_at: u64) -> Result {
    // SAFETY: the caller upholds the contract of this function.
    unsafe { show_attr(inode, attr, sent_at) }.map(|_shown| ())
}

/// # Safety
///
/// As [`apply_attr`].
pub(crate) unsafe fn show_attr(
    inode: *mut bindings::inode,
    attr: &Attr,
    sent_at: u64,
) -> Result<bool> {
    // SAFETY: private state is initialized before either initial publication or
    // refresh. A live inode's operation tables cannot follow a changed kind.
    if SupportedKind::of_mode(attr.mode.get()) != Some(unsafe { node_of(inode).kind }) {
        return Err(crate::errno::estale());
    }
    let (mode, uid, gid) = validate_attr(attr).map_err(|error| match error {
        crate::session::ExtractError::Protocol(_) => EIO,
        crate::session::ExtractError::Local(error) => error,
    })?;
    let new_size = bindings::loff_t::try_from(attr.size.get()).map_err(|_| EOVERFLOW)?;
    let reply = Contents {
        size: attr.size.get(),
        mtime_sec: attr.mtime.sec.get(),
        mtime_nsec: attr.mtime.nsec.get(),
    };
    // SAFETY: the caller holds a live voidport inode whose `i_private` is set.
    unsafe {
        let presented_inode = Inode::from_raw(inode);
        let node = node_of(inode);
        let read_presented = || -> Result<Presented> {
            Ok(Presented {
                contents: Contents {
                    size: u64::try_from(presented_inode.size()).map_err(|_| EOVERFLOW)?,
                    mtime_sec: (*inode).i_mtime_sec,
                    mtime_nsec: (*inode).i_mtime_nsec,
                },
                written_at: node.written_at.load(Acquire),
                writing: presented_inode.mapping().is_tagged(Tag::Writeback),
            })
        };
        let write_fields = || {
            (*inode).i_ino = attr.ino.get();
            (*inode).i_mode = mode.presented(inode_mount(inode).mask_privileged());
            (*inode).i_uid = uid;
            (*inode).i_gid = gid;
            (*inode).i_rdev = crate::device_number::decode(attr.rdev.get());
            bindings::set_nlink(inode, attr.nlink.get());
            (*inode).i_blocks = attr.blocks.get();
            presented_inode.set_size(new_size);
            presented_inode.set_times(
                timestamp(&attr.atime),
                timestamp(&attr.mtime),
                timestamp(&attr.ctime),
            );
            raise(&node.size_confirmed_at, sent_at);
        };
        {
            let _shared = Locked::invalidate(inode, Hold::Shared)?;
            let _attr = node.attr_lock.lock();
            match cache::after_attributes(read_presented()?, reply, sent_at) {
                Attributes::Ignore => return Ok(false),
                Attributes::Apply => {
                    write_fields();
                    return Ok(true);
                }
                Attributes::ApplyAndDrop => {}
            }
        }
        let _exclusive = Locked::invalidate(inode, Hold::Exclusive)?;
        let presented = read_presented()?;
        match cache::after_attributes(presented, reply, sent_at) {
            Attributes::Ignore => return Ok(false),
            Attributes::Apply => {}
            Attributes::ApplyAndDrop => {
                let lease_epoch = node.pages_leased_epoch.load(Acquire);
                let own_leased_mtime = lease_epoch != 0
                    && reply.size == presented.contents.size
                    && presented.written_at != 0
                    && !has_uncached_mappings(inode)
                    && inode_mount(inode)
                        .grants
                        .gate()
                        .may_fill_since(node.node_id, lease_epoch);
                if !own_leased_mtime {
                    if has_uncached_mappings(inode) {
                        bump_uncached_generation(inode);
                        presented_inode
                            .mapping()
                            .unmap_all(presented.contents.size, reply.size);
                    }
                    invalidate_pages(inode)?;
                }
            }
        }
        let _attr = node.attr_lock.lock();
        write_fields();
        Ok(true)
    }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn mark_pages_leased(inode: *mut bindings::inode, epoch: u64) {
    // SAFETY: the caller promises a live, initialised inode.
    let (mount, node) = unsafe { (inode_mount(inode), node_of(inode)) };
    if mount.grants.gate().epoch() == epoch {
        node.pages_leased_epoch.store(epoch, Release);
    }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn clear_pages_leased(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }.pages_leased_epoch.store(0, Release);
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn enter_uncached_mapping(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }
        .uncached_maps
        .fetch_add(1, Release);
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode, and the mapping was
/// counted by [`enter_uncached_mapping`].
pub(crate) unsafe fn leave_uncached_mapping(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialised inode with a matching
    // prior `enter_uncached_mapping`.
    unsafe { node_of(inode) }
        .uncached_maps
        .fetch_sub(1, Release);
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn has_uncached_mappings(inode: *mut bindings::inode) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }.uncached_maps.load(Acquire) > 0
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn uncached_generation(inode: *mut bindings::inode) -> u64 {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }.uncached_gen.load(Acquire)
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode, and the caller holds
/// its invalidate lock.
pub(crate) unsafe fn bump_uncached_generation(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialised inode and holds its
    // invalidate lock.
    unsafe { node_of(inode) }.uncached_gen.fetch_add(1, Full);
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn doubt_size(inode: *mut bindings::inode) {
    // SAFETY: the caller promises a live, initialised inode.
    let (node, mount) = unsafe { (node_of(inode), inode_mount(inode)) };
    if node.kind == SupportedKind::Regular {
        raise(&node.size_doubted_at, mount.count_event());
    }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn size_doubted(inode: *mut bindings::inode) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    let node = unsafe { node_of(inode) };
    node.size_confirmed_at.load(Relaxed) < node.size_doubted_at.load(Relaxed)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SharedMapMode {
    PageCache,
    Dax,
}

struct SharedMaps {
    dax: usize,
    pagecache: usize,
}

impl SharedMaps {
    fn count(&mut self, mode: SharedMapMode) -> &mut usize {
        match mode {
            SharedMapMode::PageCache => &mut self.pagecache,
            SharedMapMode::Dax => &mut self.dax,
        }
    }

    fn mode(&self) -> Option<SharedMapMode> {
        if self.dax > 0 {
            Some(SharedMapMode::Dax)
        } else if self.pagecache > 0 {
            Some(SharedMapMode::PageCache)
        } else {
            None
        }
    }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn shared_map_mode(inode: *mut bindings::inode) -> Option<SharedMapMode> {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }.shared_maps.lock().mode()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DaxOffer {
    Always,
    JoinExisting,
    Never,
}

pub(crate) enum SharedFallback<P> {
    PageCache(P),
    UncachedReadOnly,
    Unavailable,
}

pub(crate) enum SharedMapDecision<P> {
    Dax,
    PageCache(P),
    UncachedReadOnly,
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn enter_shared_mapping<P>(
    inode: *mut bindings::inode,
    offer: DaxOffer,
    fallback: SharedFallback<impl FnOnce() -> Result<P>>,
) -> Result<SharedMapDecision<P>> {
    // SAFETY: the caller promises a live, initialised inode.
    let mut maps = unsafe { node_of(inode) }.shared_maps.lock();
    let window = match offer {
        DaxOffer::Always => maps.pagecache == 0,
        DaxOffer::JoinExisting => maps.dax > 0,
        DaxOffer::Never if maps.dax > 0 => return Err(ENODEV),
        DaxOffer::Never => false,
    };
    let decision = match fallback {
        _ if window => SharedMapDecision::Dax,
        SharedFallback::PageCache(allocate) => SharedMapDecision::PageCache(allocate()?),
        SharedFallback::UncachedReadOnly => SharedMapDecision::UncachedReadOnly,
        SharedFallback::Unavailable => return Err(ENODEV),
    };
    match decision {
        SharedMapDecision::Dax => *maps.count(SharedMapMode::Dax) += 1,
        SharedMapDecision::PageCache(_) => *maps.count(SharedMapMode::PageCache) += 1,
        SharedMapDecision::UncachedReadOnly => {}
    }
    Ok(decision)
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn copy_shared(inode: *mut bindings::inode, mode: SharedMapMode) {
    // SAFETY: the caller promises a live, initialised inode.
    let mut maps = unsafe { node_of(inode) }.shared_maps.lock();
    *maps.count(mode) += 1;
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode, and the mapping was
/// counted with `mode`.
pub(crate) unsafe fn leave_shared(inode: *mut bindings::inode, mode: SharedMapMode) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    let mut maps = unsafe { node_of(inode) }.shared_maps.lock();
    let count = maps.count(mode);
    *count -= 1;
    *count == 0
}

/// # Safety
///
/// `inode` must be a live, initialized voidport inode.
pub(crate) unsafe fn refresh(inode: *mut bindings::inode, caller: Caller) -> Result {
    // SAFETY: the caller promises initialized private state on a live inode.
    let (node, mount) = unsafe { (node_of(inode), inode_mount(inode)) };
    let kept = mount.grants.kept();
    let sent_at = mount.writes();
    if kept.keeps_attributes(&node.attributes) {
        raise(&node.size_confirmed_at, sent_at);
        return Ok(());
    }
    let epoch = kept.attributes_epoch();
    let granted = mount.session.getattr(caller, node.node_id, None)?;
    // SAFETY: as above. Local representation and invalidation errors do not
    // affect the healthy connection that supplied these attributes.
    if unsafe { show_attr(inode, &granted.value, sent_at) }? {
        kept.keep_attributes(&node.attributes, granted.grants, epoch);
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub(crate) enum WriteExtent {
    WholeFile,
    Bytes {
        offset: u64,
        len: u64,
    },
}

#[must_use]
pub(crate) struct SessionWrite {
    inode: *mut bindings::inode,
    extent: WriteExtent,
}

impl SessionWrite {
    /// # Safety
    ///
    /// `inode` is a live, initialised voidport inode for as long as the
    /// value lives.
    pub(crate) unsafe fn start(inode: *mut bindings::inode, extent: WriteExtent) -> Self {
        let write = Self { inode, extent };
        write.end_streams();
        write
    }

    fn end_streams(&self) {
        // SAFETY: `start` requires a live, initialised inode.
        unsafe { node_of(self.inode) }.streams.write(self.extent);
    }

    pub(crate) fn applied(self) -> u64 {
        // SAFETY: `start` requires a live, initialised inode.
        let count = unsafe { inode_mount(self.inode) }.count_write();
        // SAFETY: as above.
        unsafe { record_write(self.inode, count) };
        count
    }

    pub(crate) fn applied_with_size(self, size: Option<bindings::loff_t>) {
        // SAFETY: `start` requires a live, initialised inode.
        let (mount, node, presented_inode) = unsafe {
            (
                inode_mount(self.inode),
                node_of(self.inode),
                Inode::from_raw(self.inode),
            )
        };
        let attr = node.attr_lock.lock();
        let count = mount.count_write();
        raise(&node.written_at, count);
        if let Some(size) = size {
            presented_inode.set_size(size);
        }
        drop(attr);
    }

    /// # Safety
    ///
    /// The caller holds the inode lock and the invalidate lock of the inode
    /// exclusively.
    pub(crate) unsafe fn resized(self, size: bindings::loff_t) -> u64 {
        // SAFETY: the promises of the caller and of `start` hold, including
        // exclusive ownership of the invalidate lock.
        unsafe {
            if has_uncached_mappings(self.inode) {
                bump_uncached_generation(self.inode);
            }
            bindings::truncate_setsize(self.inode, size);
        }
        self.applied()
    }
}

impl Drop for SessionWrite {
    fn drop(&mut self) {
        self.end_streams();
    }
}

/// # Safety
///
/// `inode` is a live voidport inode.
pub(crate) unsafe fn write_back_all(inode: *mut bindings::inode) -> Result {
    // SAFETY: the inode is live, and its mapping as long.
    to_result(unsafe {
        bindings::filemap_write_and_wait_range((*inode).i_mapping, 0, bindings::loff_t::MAX)
    })
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
unsafe fn record_write(inode: *mut bindings::inode, count: u64) {
    // SAFETY: the caller promises a live, initialised inode.
    raise(unsafe { &node_of(inode).written_at }, count);
}

fn raise(counter: &Atomic<u64>, count: u64) {
    let mut latest = counter.load(Relaxed);
    while latest < count {
        match counter.cmpxchg(latest, count, Release) {
            Ok(_) => break,
            Err(current) => latest = current,
        }
    }
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn reserve_flush(
    inode: *mut bindings::inode,
    caller: Caller,
    lock_owner: u64,
) -> Result {
    // SAFETY: the caller promises a live, initialised inode.
    let node = unsafe { node_of(inode) };
    reserve_once(&node.flushes, lock_owner, || {
        Cleanup::flush(caller, node.node_id, lock_owner)
    })
}

fn reserve_once(
    records: &Mutex<RBTree<u64, KBox<Cleanup>>>,
    lock_owner: u64,
    reserve: impl FnOnce() -> Result<KBox<Cleanup>>,
) -> Result {
    if records.lock().get(&lock_owner).is_some() {
        return Ok(());
    }
    let entry = RBTreeNode::new(lock_owner, reserve()?, GFP_KERNEL)?;
    let mut records = records.lock();
    if records.get(&lock_owner).is_none() {
        records.insert(entry);
    }
    Ok(())
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn placed_locks(inode: *mut bindings::inode, lock_owner: u64) -> bool {
    // SAFETY: the caller promises a live, initialised inode.
    owes_flush(unsafe { node_of(inode) }, lock_owner)
}

fn owes_flush(node: &Node, lock_owner: u64) -> bool {
    node.flushes.lock().get(&lock_owner).is_some()
}

/// # Safety
///
/// `inode` must be a live, initialised voidport inode.
pub(crate) unsafe fn take_flush(
    inode: *mut bindings::inode,
    lock_owner: u64,
) -> Option<KBox<Cleanup>> {
    // SAFETY: the caller promises a live, initialised inode.
    unsafe { node_of(inode) }.flushes.lock().remove(&lock_owner)
}

fn timestamp(time: &Timespec) -> Timestamp {
    Timestamp {
        sec: time.sec.get(),
        nsec: time.nsec.get(),
    }
}

/// # Safety
///
/// `inode` must be a voidport inode being evicted, past any final page
/// truncation.
pub(crate) unsafe fn evict(inode: *mut bindings::inode) {
    // SAFETY: the evict path passes a live inode this filesystem owns.
    unsafe {
        crate::dax::evicting(inode);
        bindings::truncate_inode_pages_final((*inode).i_mapping);
        bindings::clear_inode(inode);
        let private = (*inode).i_private;
        if private.is_null() {
            return;
        }
        let node = &*private.cast::<Node>();
        let mount = inode_mount(inode);
        mount.inodes.forget(node.node_id, inode);
        node.writers.clear();
        node.xattrs.clear();
        drop(core::mem::take(&mut *node.flushes.lock()));
        let outstanding = node.lookup.load(Relaxed);
        if outstanding > 0 && node.node_id != ROOT_NODE_ID {
            mount
                .session
                .forget(Caller::current(), node.node_id, outstanding);
        }
    }
}

/// # Safety
///
/// `inode` must be an unhashed inode whose RCU grace period has elapsed.
pub(crate) unsafe extern "C" fn free(inode: *mut bindings::inode) {
    // SAFETY: the VFS invokes `free_inode` after an RCU grace period, so no
    // lock-free RCU reader still accesses `i_private`. Allocation failures can
    // reach this callback without private data.
    unsafe {
        let private = (*inode).i_private;
        if !private.is_null() {
            (*inode).i_private = core::ptr::null_mut();
            drop(KBox::from_raw(private.cast::<Node>()));
        }
        bindings::free_inode_nonrcu(inode);
    }
}
