// SPDX-License-Identifier: GPL-2.0

#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include <linux/scatterlist.h>
#include "../compat.h"
#include "voidport_helpers.h"

struct folio *voidport_readahead_folio(struct readahead_control *rac)
{
	return readahead_folio(rac);
}

loff_t voidport_folio_pos(const struct folio *folio)
{
	return folio_pos(folio);
}

size_t voidport_folio_size(const struct folio *folio)
{
	return folio_size(folio);
}

void *voidport_kmap_local_folio(struct folio *folio, size_t offset)
{
	return kmap_local_folio(folio, offset);
}

/* Macro or inline according to the architecture's cache-coherence API. */
void voidport_flush_dcache_folio(struct folio *folio)
{
	flush_dcache_folio(folio);
}

/*
 * mapping_gfp_mask and the FGP flags are inline and macros. A folio that is
 * absent and not to be created, or that cannot be allocated, is an error
 * pointer.
 */
struct folio *voidport_write_folio(struct address_space *mapping,
				   pgoff_t index, bool create)
{
	return __filemap_get_folio(mapping, index,
				   FGP_LOCK | (create ? FGP_CREAT : 0),
				   mapping_gfp_mask(mapping));
}

bool voidport_folio_test_uptodate(struct folio *folio)
{
	return folio_test_uptodate(folio);
}

void voidport_folio_mark_uptodate(struct folio *folio)
{
	folio_mark_uptodate(folio);
}

/* A folio that is absent is an error pointer. */
struct folio *voidport_get_folio(struct address_space *mapping, pgoff_t index)
{
	return filemap_get_folio(mapping, index);
}

void voidport_folio_put(struct folio *folio)
{
	folio_put(folio);
}

/* Writeback errors and the page cache tags are static inlines. */
void voidport_mapping_set_error(struct address_space *mapping, int error)
{
	mapping_set_error(mapping, error);
}

bool voidport_mapping_dirty(struct address_space *mapping)
{
	return mapping_tagged(mapping, PAGECACHE_TAG_DIRTY);
}

bool voidport_mapping_writeback(struct address_space *mapping)
{
	return mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK);
}

/* iov_iter_extract_will_pin is a static inline over the iterator. */
bool voidport_iov_iter_extract_will_pin(const struct iov_iter *iter)
{
	return iov_iter_extract_will_pin(iter);
}

/* generic_write_sync is a static inline over vfs_fsync_range. */
ssize_t voidport_write_sync(struct kiocb *iocb, ssize_t count)
{
	return generic_write_sync(iocb, count);
}

loff_t voidport_i_size_read(const struct inode *inode)
{
	return i_size_read(inode);
}

void voidport_i_size_write(struct inode *inode, loff_t size)
{
	i_size_write(inode, size);
}

void voidport_inode_set_times(struct inode *inode, struct timespec64 atime,
			      struct timespec64 mtime, struct timespec64 ctime)
{
	inode_set_atime_to_ts(inode, atime);
	inode_set_mtime_to_ts(inode, mtime);
	inode_set_ctime_to_ts(inode, ctime);
}

/* Compatibility selects an inline accessor or READ_ONCE on the older ABI. */
bool voidport_inode_is_new(struct inode *inode)
{
	return voidport_inode_state(inode) & I_NEW;
}

/* The device number encoding of a stat is a static inline. */
dev_t voidport_new_decode_dev(u32 dev)
{
	return new_decode_dev(dev);
}

/* d_in_lookup is a static inline over the dentry flags. */
bool voidport_d_in_lookup(const struct dentry *dentry)
{
	return d_in_lookup(dentry);
}

/* ACL_DONT_CACHE is a pointer-cast macro. */
void voidport_inode_uncache_acls(struct inode *inode)
{
	inode->i_acl = ACL_DONT_CACHE;
	inode->i_default_acl = ACL_DONT_CACHE;
}

void *voidport_posix_acl_to_xattr(const struct posix_acl *acl, size_t *size)
{
	return voidport_posix_acl_value(acl, size);
}

/* posix_acl_xattr_name is a static inline. */
const char *voidport_posix_acl_xattr_name(int type)
{
	return posix_acl_xattr_name(type);
}

/* Directory emission is static inline, including the dot-entry handling. */
bool voidport_dir_emit_dots(struct file *file, struct dir_context *ctx)
{
	return dir_emit_dots(file, ctx);
}

bool voidport_dir_emit(struct dir_context *ctx, const char *name, int len,
		       u64 ino, unsigned int type)
{
	return dir_emit(ctx, name, len, ino, type);
}

/*
 * struct file_lock has a layout that structure randomization may reorder,
 * which a generated binding cannot follow.
 */
struct voidport_record_lock voidport_lock_read(const struct file_lock *fl)
{
	return (struct voidport_record_lock){
		.start = fl->fl_start,
		.end = fl->fl_end,
		.owner = fl->c.flc_owner,
		.pid = fl->c.flc_pid,
		.type = fl->c.flc_type,
		.sleep = fl->c.flc_flags & FL_SLEEP,
		.deferred_grant = fl->fl_lmops && fl->fl_lmops->lm_grant,
	};
}

/* IS_GETLK is a macro over the 32-bit and the 64-bit test commands. */
bool voidport_lock_is_getlk(int cmd)
{
	return IS_GETLK(cmd);
}

void voidport_lock_conflict(struct file_lock *fl,
			    struct voidport_record_lock conflict)
{
	fl->fl_start = conflict.start;
	fl->fl_end = conflict.end;
	fl->c.flc_pid = conflict.pid;
	fl->c.flc_type = conflict.type;
}

/* The pages a descriptor chain lists, and the references it has to them. */
void voidport_sg_set_page(struct scatterlist *sg, struct page *page,
			  unsigned int len, unsigned int offset)
{
	sg_set_page(sg, page, len, offset);
}

struct page *voidport_folio_page(struct folio *folio, unsigned long index)
{
	return folio_page(folio, index);
}

void voidport_get_page(struct page *page)
{
	get_page(page);
}

void voidport_put_page(struct page *page)
{
	put_page(page);
}

void voidport_release_fault_lock(struct vm_fault *vmf)
{
	release_fault_lock(vmf);
}
