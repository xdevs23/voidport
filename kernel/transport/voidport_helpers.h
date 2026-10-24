/* SPDX-License-Identifier: GPL-2.0 */
#ifndef VOIDPORT_HELPERS_H
#define VOIDPORT_HELPERS_H

#include <linux/fs.h>
#include <linux/pagemap.h>
#include <linux/types.h>
#include <linux/uio.h>
#include "../compat.h"

struct file_lock;
struct posix_acl;

loff_t voidport_i_size_read(const struct inode *inode);
void voidport_i_size_write(struct inode *inode, loff_t size);
void voidport_inode_set_times(struct inode *inode, struct timespec64 atime,
			      struct timespec64 mtime, struct timespec64 ctime);
bool voidport_inode_is_new(struct inode *inode);
dev_t voidport_new_decode_dev(u32 dev);
bool voidport_d_in_lookup(const struct dentry *dentry);
void voidport_inode_uncache_acls(struct inode *inode);
void *voidport_posix_acl_to_xattr(const struct posix_acl *acl, size_t *size);
const char *voidport_posix_acl_xattr_name(int type);
bool voidport_dir_emit_dots(struct file *file, struct dir_context *ctx);
bool voidport_dir_emit(struct dir_context *ctx, const char *name, int len,
		       u64 ino, unsigned int type);
struct voidport_record_lock voidport_lock_read(const struct file_lock *fl);
bool voidport_lock_is_getlk(int cmd);
void voidport_lock_conflict(struct file_lock *fl,
			    struct voidport_record_lock conflict);

#endif /* VOIDPORT_HELPERS_H */
