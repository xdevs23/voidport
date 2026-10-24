// SPDX-License-Identifier: GPL-2.0

#include <linux/fs.h>
#include <linux/filelock.h>
#include <linux/highmem.h>
#include <linux/pagemap.h>
#include "../compat.h"
#include "voidport_helpers.h"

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

