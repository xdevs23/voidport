use std::error::Error;
use std::iter;

use voidport::kernel::KernelError;
use voidport::mount::TeardownError;

use crate::{DeviceSubscriptionError, KernelMountError, ReadyError};

pub fn report(program: &str, error: &(dyn Error + 'static)) {
    let mut causes = iter::successors(Some(error), |&error| error.source());
    let line = causes
        .clone()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(": ");
    eprintln!("{program}: {line}");
    if let Some(step) = causes.find_map(next_step) {
        eprintln!("{program}: next step: {step}");
    }
}

fn next_step(error: &(dyn Error + 'static)) -> Option<&'static str> {
    if let Some(error) = error.downcast_ref::<KernelError>() {
        return Some(kernel_step(error));
    }
    if let Some(error) = error.downcast_ref::<KernelMountError>() {
        return Some(match error {
            KernelMountError::FuseOnly { .. } => {
                "leave that flag out, because a mount through the kernel module runs no FUSE client"
            }
            KernelMountError::DeviceNeedsModule { source } | KernelMountError::Kernel(source) => {
                kernel_step(source)
            }
        });
    }
    if error.is::<DeviceSubscriptionError>() {
        return Some(
            "subscribe over TCP, unix socket, or vsock (for example voidport+vsock://2:<port>/@namespace), then mount shares with the virtio URL",
        );
    }
    if let Some(TeardownError::Unmount(_)) = error.downcast_ref::<TeardownError>() {
        return Some(
            "once the cause above is fixed, run voidport umount <mountpoint> to unmount the mountpoint",
        );
    }
    error
        .is::<ReadyError>()
        .then_some("mount with NOTIFY_SOCKET unset, or naming a socket that receives datagrams")
}

fn kernel_step(error: &KernelError) -> &'static str {
    match error {
        KernelError::Url(_) => "write the URL in one of the forms that voidport mount --help shows",
        KernelError::Vsock => "mount a vsock URL with voidport mount, which mounts it over FUSE",
        KernelError::ShareOption { .. } => "remove that option, because the URL already sets it",
        KernelError::Target { .. } => "check that the mountpoint is an existing directory",
        KernelError::Lookup { .. } | KernelError::NoAddress { .. } => {
            "check the host name, or write the address of the server in the URL"
        }
        KernelError::TooLong { .. } => "shorten the value of that option",
        KernelError::NoModule => {
            "load the voidport kernel module, for example with modprobe voidport"
        }
        KernelError::NotPermitted => "mount as root, or with the CAP_SYS_ADMIN capability",
        KernelError::Context { .. } => {
            "check what stops this process from opening a filesystem context, such as a seccomp filter"
        }
        KernelError::Configure { .. } => "correct the mount options the kernel names above",
        KernelError::Refused { server, .. } if server.is_virtio() => {
            "check that the virtio device is bound to voidport and that voidportd serves the namespace and path in the URL"
        }
        KernelError::Refused { .. } => {
            "check that voidportd runs at that address and shares the namespace and the path of the URL"
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn a_mountpoint_left_mounted_names_the_unmount_as_the_next_step() {
        let failed = TeardownError::Unmount(io::Error::from_raw_os_error(libc::EPERM));
        assert!(next_step(&failed).is_some_and(|step| step.contains("voidport umount")));
    }

    #[test]
    fn a_virtio_mount_without_the_module_names_the_module_as_the_next_step() {
        let failed = KernelMountError::DeviceNeedsModule {
            source: KernelError::NoModule,
        };
        assert!(next_step(&failed).is_some_and(|step| step.contains("modprobe voidport")));
    }

    #[test]
    fn a_virtio_subscription_names_a_socket_url_as_the_next_step() {
        assert!(
            next_step(&DeviceSubscriptionError)
                .is_some_and(|step| step.contains("voidport+vsock://"))
        );
    }
}
