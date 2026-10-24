/* SPDX-License-Identifier: GPL-2.0 */
#ifndef VOIDPORT_COMPAT_H
#define VOIDPORT_COMPAT_H

#include <linux/filelock.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/fs_struct.h>
#include <linux/namei.h>
#include <linux/pagemap.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/xattr.h>

/* Bindgen cannot evaluate the typed or cast expressions in these macros. */
#ifdef __BINDGEN__
static const unsigned int VOIDPORT_LOOKUP_RCU = LOOKUP_RCU;
static const unsigned int VOIDPORT_SB_RDONLY = SB_RDONLY;
static const unsigned int VOIDPORT_SB_POSIXACL = SB_POSIXACL;
static const unsigned int VOIDPORT_SB_SYNCHRONOUS = SB_SYNCHRONOUS;
static const unsigned int VOIDPORT_FMODE_OPENED = FMODE_OPENED;
static const unsigned int VOIDPORT_FMODE_CREATED = FMODE_CREATED;
static const fmode_t VOIDPORT_FMODE_CAN_ODIRECT = FMODE_CAN_ODIRECT;
static const fop_flags_t VOIDPORT_FOP_DONTCACHE = FOP_DONTCACHE;
static const fgf_t VOIDPORT_FGP_LOCK = FGP_LOCK;
static const fgf_t VOIDPORT_FGP_CREAT = FGP_CREAT;
static const unsigned int VOIDPORT_IOCB_DSYNC = IOCB_DSYNC;
static const unsigned int VOIDPORT_IOCB_SYNC = IOCB_SYNC;
#endif

#endif /* VOIDPORT_COMPAT_H */
