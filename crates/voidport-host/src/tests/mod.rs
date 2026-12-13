// SPDX-License-Identifier: AGPL-3.0-only

pub(super) type TestResult = Result<(), Box<dyn std::error::Error>>;

mod dir_direct;
mod fs_ops_reclaim;
mod io_uring;
mod locks_leases;
mod meta_xattr;
mod open_attr;
mod reopen_backing;
