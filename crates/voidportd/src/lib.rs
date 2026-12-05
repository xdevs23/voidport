pub mod control;
pub mod daemon;
pub mod data;
pub mod error;
pub mod holder;
pub mod host;
pub mod launch;
pub mod lockfile;
pub mod namespace;
mod random;
pub mod reclaim;
pub mod records;
pub mod registry;
pub mod seed;
pub mod share;
pub mod socket;
pub mod state;

#[cfg(test)]
mod tests {
    #[global_allocator]
    pub(crate) static ALLOC: voidport_test_alloc::TestAlloc = voidport_test_alloc::TestAlloc::new();
}
