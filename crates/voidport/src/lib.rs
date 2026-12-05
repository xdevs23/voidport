pub mod client;
pub mod defaults;
pub mod fuse;
pub mod guardian;
pub mod kernel;
pub mod mount;
mod signal;
pub mod subscribe;
pub mod url;

#[cfg(test)]
mod tests {
    #[global_allocator]
    pub(crate) static ALLOC: voidport_test_alloc::TestAlloc = voidport_test_alloc::TestAlloc::new();
}
