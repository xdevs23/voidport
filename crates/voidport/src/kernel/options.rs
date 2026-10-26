use std::borrow::Cow;
use std::os::fd::OwnedFd;

use rustix::mount::{MountAttrFlags, MountFlags, fsconfig_set_flag, fsconfig_set_string};
use voidport_session::options::{MountOption, Seconds};

use crate::fuse::FileIo;
use crate::fuse::attr::Privileged;
use crate::mount::{Access, MountOptions};

const READ_ONLY: &str = "ro";

const READ_WRITE: &str = "rw";

const REMOUNT: &str = "remount";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KernelMountOptions {
    pub(super) flags: GenericFlags,
    pub(super) given: Vec<Given>,
    remount: bool,
}

impl KernelMountOptions {
    /// The options mount(8) and fstab act on are listed under
    /// "FILESYSTEM-INDEPENDENT MOUNT OPTIONS" and "EXTERNAL HELPERS" of
    /// mount(8), <https://man7.org/linux/man-pages/man8/mount.8.html>.
    pub fn from_mount_options<'a>(options: impl IntoIterator<Item = &'a str>) -> Self {
        let mut flags = GenericFlags::default();
        let mut given = Vec::new();
        let mut remount = false;
        for option in options {
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (option, None),
            };
            match (name, value) {
                ("", None) => {}
                (REMOUNT, None) => remount = true,
                (READ_ONLY, None) => flags.set(MountAttrFlags::MOUNT_ATTR_RDONLY, true),
                (READ_WRITE, None) => flags.set(MountAttrFlags::MOUNT_ATTR_RDONLY, false),
                ("nosuid", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOSUID, true),
                ("suid", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOSUID, false),
                ("nodev", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NODEV, true),
                ("dev", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NODEV, false),
                ("noexec", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, true),
                ("exec", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOEXEC, false),
                ("nosymfollow", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW, true),
                ("symfollow", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW, false),
                ("noatime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOATIME, true),
                ("atime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NOATIME, false),
                ("strictatime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_STRICTATIME, true),
                ("nostrictatime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_STRICTATIME, false),
                ("nodiratime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NODIRATIME, true),
                ("diratime", None) => flags.set(MountAttrFlags::MOUNT_ATTR_NODIRATIME, false),
                (
                    // Relative atime is what a mount has unless noatime or
                    // strictatime is given, so neither spelling changes it.
                    "relatime" | "norelatime"
                    // What mount(8) and fstab act on, before a helper runs.
                    | "defaults" | "auto" | "noauto" | "nofail" | "_netdev" | "user" | "nouser"
                    | "users" | "nousers" | "owner" | "noowner" | "group" | "nogroup",
                    None,
                )
                | ("user" | "comment" | "helper" | "uhelper", Some(_)) => {}
                (name, _) if name.starts_with("x-") || name.starts_with("X-") => {}
                (name, None) => given.push(Given::Flag(name.to_owned())),
                (name, Some(value)) => given.push(Given::Value {
                    name: name.to_owned(),
                    value: value.to_owned(),
                }),
            }
        }
        Self {
            flags,
            given,
            remount,
        }
    }

    /// The other fields of `options` shape only the FUSE client.
    #[must_use]
    pub fn for_client(options: &MountOptions) -> Self {
        let mut given = vec![Given::Value {
            name: option_name(MountOption::ReconnectStall).into_owned(),
            value: Seconds(options.reconnect_stall).to_string(),
        }];
        if options.privileged_bits == Privileged::Masked {
            given.push(Given::flag(MountOption::NoPrivilegedBits));
        }
        if options.file_io == FileIo::Direct {
            given.push(Given::flag(MountOption::DirectIo));
        }
        let mut flags = GenericFlags::default();
        flags.set(
            MountAttrFlags::MOUNT_ATTR_RDONLY,
            options.access == Access::ReadOnly,
        );
        Self {
            flags,
            given,
            remount: false,
        }
    }

    #[must_use]
    pub fn remounts(&self) -> bool {
        self.remount
    }

    pub(super) fn configure(&self, context: &OwnedFd) -> rustix::io::Result<()> {
        for given in &self.given {
            match given {
                Given::Flag(name) => fsconfig_set_flag(context, name.as_str()),
                Given::Value { name, value } => {
                    fsconfig_set_string(context, name.as_str(), value.as_str())
                }
            }?;
        }
        fsconfig_set_flag(
            context,
            if self.flags.read_only() {
                READ_ONLY
            } else {
                READ_WRITE
            },
        )
    }
}

/// Module option names are ASCII, so the lossy conversion loses nothing.
pub(super) fn option_name(option: MountOption) -> Cow<'static, str> {
    option.name().to_string_lossy()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Given {
    Flag(String),
    Value { name: String, value: String },
}

impl Given {
    fn flag(option: MountOption) -> Self {
        Self::Flag(option_name(option).into_owned())
    }

    pub(super) fn name(&self) -> &str {
        match self {
            Self::Flag(name) | Self::Value { name, .. } => name,
        }
    }

    pub(super) fn selects_the_share(&self) -> bool {
        MountOption::named(self.name().as_bytes()).is_some_and(MountOption::selects_the_share)
    }
}

/// The attributes the generic mount options give. `noatime` and
/// `strictatime` are kept apart, so [`Self::attributes`] lets `strictatime`
/// win whatever their order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct GenericFlags(MountAttrFlags);

impl Default for GenericFlags {
    fn default() -> Self {
        Self(MountAttrFlags::empty())
    }
}

impl GenericFlags {
    fn set(&mut self, attribute: MountAttrFlags, given: bool) {
        self.0.set(attribute, given);
    }

    fn read_only(self) -> bool {
        self.0.contains(MountAttrFlags::MOUNT_ATTR_RDONLY)
    }

    pub(super) fn attributes(self) -> MountAttrFlags {
        let atime = MountAttrFlags::MOUNT_ATTR_NOATIME | MountAttrFlags::MOUNT_ATTR_STRICTATIME;
        self.0.difference(atime)
            | if self.0.contains(MountAttrFlags::MOUNT_ATTR_STRICTATIME) {
                MountAttrFlags::MOUNT_ATTR_STRICTATIME
            } else if self.0.contains(MountAttrFlags::MOUNT_ATTR_NOATIME) {
                MountAttrFlags::MOUNT_ATTR_NOATIME
            } else {
                MountAttrFlags::MOUNT_ATTR_RELATIME
            }
    }

    /// A `mount(2)` remount sets every attribute of the mount at once.
    pub(super) fn remount_flags(self) -> MountFlags {
        let attributes = self.attributes();
        [
            (MountAttrFlags::MOUNT_ATTR_RDONLY, MountFlags::RDONLY),
            (MountAttrFlags::MOUNT_ATTR_NOSUID, MountFlags::NOSUID),
            (MountAttrFlags::MOUNT_ATTR_NODEV, MountFlags::NODEV),
            (MountAttrFlags::MOUNT_ATTR_NOEXEC, MountFlags::NOEXEC),
            (
                MountAttrFlags::MOUNT_ATTR_NOSYMFOLLOW,
                MountFlags::NOSYMFOLLOW,
            ),
            (
                MountAttrFlags::MOUNT_ATTR_NODIRATIME,
                MountFlags::NODIRATIME,
            ),
            (MountAttrFlags::MOUNT_ATTR_RELATIME, MountFlags::RELATIME),
            (MountAttrFlags::MOUNT_ATTR_NOATIME, MountFlags::NOATIME),
            (
                MountAttrFlags::MOUNT_ATTR_STRICTATIME,
                MountFlags::STRICTATIME,
            ),
        ]
        .into_iter()
        .filter(|(attribute, _)| attributes.contains(*attribute))
        .fold(MountFlags::BIND, |flags, (_, flag)| flags | flag)
    }
}
