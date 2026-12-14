use anyhow::{Result, bail};
use voidport_control::{
    Listener, MetadataSpec, NamespaceName, NamespaceSpec, OwnershipSpec, Request, Rule, ShareMode,
    XattrRule,
};

use crate::cli::{
    AuthCommand, Command, DirectIoCommand, ListenerArgs, ListenerCommand, MetadataArgs,
    MetadataBackendArg, NamespaceCommand, OwnershipArgs, OwnershipCommand, OwnershipModeArg,
    PermissionCommand, PrivilegedBitsCommand, RuleCommand, SessionCommand, ShareModeArg,
    XattrCommand,
};

impl ListenerArgs {
    pub fn to_listener(&self) -> Result<Listener> {
        match (self.addr, &self.unix, self.vsock, &self.vhost_user) {
            (Some(addr), None, None, None) => Ok(Listener::Tcp { addr }),
            (None, Some(path), None, None) => Ok(Listener::Unix { path: path.clone() }),
            (None, None, Some(port), None) => Ok(Listener::vsock(port)),
            (None, None, None, Some(path)) => Ok(Listener::VhostUser { path: path.clone() }),
            _ => bail!("listener add takes exactly one of --addr, --unix, --vsock or --vhost-user"),
        }
    }
}

impl OwnershipArgs {
    pub fn to_spec(&self, required: bool) -> Result<OwnershipSpec> {
        let Some(mode) = self.mode else {
            if required {
                bail!("--ownership is required: one of map, passthrough, static");
            }
            self.reject_map_flags()?;
            self.reject_static_flags()?;
            return Ok(OwnershipSpec::default());
        };
        match mode {
            OwnershipModeArg::Map => {
                self.reject_static_flags()?;
                Ok(OwnershipSpec::Map {
                    unmapped: self.unmapped.unwrap_or_default().into(),
                    squash_uid: self
                        .squash_uid
                        .unwrap_or(voidport_control::DEFAULT_SQUASH_ID),
                    squash_gid: self
                        .squash_gid
                        .unwrap_or(voidport_control::DEFAULT_SQUASH_ID),
                    uid_map: self.uid_map.clone(),
                    gid_map: self.gid_map.clone(),
                })
            }
            OwnershipModeArg::Passthrough => {
                self.reject_map_flags()?;
                self.reject_static_flags()?;
                Ok(OwnershipSpec::Passthrough {})
            }
            OwnershipModeArg::Static => {
                self.reject_map_flags()?;
                match (self.static_uid, self.static_gid) {
                    (Some(uid), Some(gid)) => Ok(OwnershipSpec::Static { uid, gid }),
                    _ => bail!("--ownership static requires --static-uid and --static-gid"),
                }
            }
        }
    }

    fn reject_map_flags(&self) -> Result<()> {
        if !self.uid_map.is_empty()
            || !self.gid_map.is_empty()
            || self.unmapped.is_some()
            || self.squash_uid.is_some()
            || self.squash_gid.is_some()
        {
            bail!("--uid-map, --gid-map, --unmapped and --squash-* apply only to --ownership map");
        }
        Ok(())
    }

    fn reject_static_flags(&self) -> Result<()> {
        if self.static_uid.is_some() || self.static_gid.is_some() {
            bail!("--static-uid and --static-gid apply only to --ownership static");
        }
        Ok(())
    }
}

impl MetadataArgs {
    pub fn to_spec(&self) -> Result<MetadataSpec> {
        match self.backend.unwrap_or(MetadataBackendArg::Sqlite) {
            MetadataBackendArg::Sqlite => Ok(MetadataSpec::Sqlite {
                path: self.path.clone(),
            }),
            MetadataBackendArg::Xattr => {
                if self.path.is_some() {
                    bail!("--metadata-path applies only to --metadata sqlite");
                }
                Ok(MetadataSpec::Xattr {})
            }
            MetadataBackendArg::None => {
                if self.path.is_some() {
                    bail!("--metadata-path applies only to --metadata sqlite");
                }
                Ok(MetadataSpec::None {})
            }
        }
    }
}

fn namespace_name(name: &str) -> Result<NamespaceName> {
    Ok(NamespaceName::new(name)?)
}

impl NamespaceCommand {
    fn to_request(&self) -> Result<Request> {
        Ok(match self {
            Self::List => Request::NamespaceList {},
            Self::Show { name } => Request::NamespaceShow {
                name: namespace_name(name)?,
            },
            Self::Create {
                name,
                ownership,
                permission,
                direct_io,
                auth,
                metadata,
            } => Request::NamespaceCreate {
                namespace: NamespaceSpec {
                    name: namespace_name(name)?,
                    permission: (*permission).into(),
                    direct_io: (*direct_io).into(),
                    auth: (*auth).into(),
                    ownership: ownership.to_spec(false)?,
                    privileged_bits: true,
                    metadata: metadata.to_spec()?,
                    rules: Vec::new(),
                    xattr: Vec::new(),
                },
            },
            Self::Delete { name } => Request::NamespaceDelete {
                name: namespace_name(name)?,
            },
        })
    }
}

impl RuleCommand {
    fn to_request(&self) -> Result<Request> {
        Ok(match self {
            Self::Add {
                namespace,
                path,
                mode,
                immutable,
                r#match,
                target,
                names_file,
            } => Request::RuleAdd {
                namespace: namespace_name(namespace)?,
                rule: Rule {
                    path: path.clone(),
                    mode: rule_mode(*mode, *immutable)?,
                    r#match: r#match.clone(),
                    target: target.clone(),
                    names_file: names_file.clone(),
                },
            },
            Self::Remove {
                namespace,
                path,
                r#match,
                names_file,
            } => Request::RuleRemove {
                namespace: namespace_name(namespace)?,
                path: path.clone(),
                r#match: r#match.clone(),
                names_file: names_file.clone(),
            },
        })
    }
}

fn rule_mode(mode: Option<ShareModeArg>, immutable: bool) -> Result<ShareMode> {
    match (mode, immutable) {
        (Some(mode), false) => Ok(mode.into()),
        (None | Some(ShareModeArg::Ro), true) => Ok(ShareMode::Immutable),
        (Some(ShareModeArg::Rw | ShareModeArg::Hidden), true) => {
            bail!("--immutable serves the path read-only: combine it with --mode ro or no --mode")
        }
        (None, false) => bail!("rule add requires --mode or --immutable"),
    }
}

impl XattrCommand {
    fn to_request(&self) -> Result<Request> {
        Ok(match self {
            Self::Add {
                namespace,
                r#match,
                read,
                write,
            } => {
                if read.is_none() && write.is_none() {
                    bail!("xattr add requires --read, --write, or both: a rule states a verdict");
                }
                Request::XattrAdd {
                    namespace: namespace_name(namespace)?,
                    rule: XattrRule {
                        r#match: r#match.clone(),
                        read: read.map(Into::into),
                        write: write.map(Into::into),
                    },
                }
            }
            Self::Remove { namespace, r#match } => Request::XattrRemove {
                namespace: namespace_name(namespace)?,
                r#match: r#match.clone(),
            },
            Self::List { namespace } => Request::NamespaceShow {
                name: namespace_name(namespace)?,
            },
        })
    }
}

impl Command {
    pub fn to_request(&self) -> Result<Request> {
        Ok(match self {
            Self::Info | Self::Listener(ListenerCommand::List) => Request::ServerInfo {},
            Self::Namespace(command) => command.to_request()?,
            Self::Rule(command) => command.to_request()?,
            Self::Xattr(command) => command.to_request()?,
            Self::Ownership(OwnershipCommand::Set {
                namespace,
                ownership,
            }) => Request::OwnershipSet {
                namespace: namespace_name(namespace)?,
                ownership: ownership.to_spec(true)?,
            },
            Self::Permission(PermissionCommand::Set { namespace, mode }) => {
                Request::PermissionSet {
                    namespace: namespace_name(namespace)?,
                    mode: (*mode).into(),
                }
            }
            Self::DirectIo(DirectIoCommand::Set { namespace, posture }) => Request::DirectIoSet {
                namespace: namespace_name(namespace)?,
                posture: (*posture).into(),
            },
            Self::PrivilegedBits(PrivilegedBitsCommand::Enable { namespace }) => {
                Request::PrivilegedBitsSet {
                    namespace: namespace_name(namespace)?,
                    enabled: true,
                }
            }
            Self::PrivilegedBits(PrivilegedBitsCommand::Disable { namespace }) => {
                Request::PrivilegedBitsSet {
                    namespace: namespace_name(namespace)?,
                    enabled: false,
                }
            }
            Self::Auth(AuthCommand::Set { namespace, mode }) => Request::AuthSet {
                namespace: namespace_name(namespace)?,
                mode: (*mode).into(),
            },
            Self::Session(SessionCommand::List {
                once_disconnected: false,
            }) => Request::SessionList {},
            Self::Session(SessionCommand::List {
                once_disconnected: true,
            }) => Request::SessionListOnceDisconnected {},
            Self::Listener(ListenerCommand::Add { endpoint }) => Request::ListenerAdd {
                listener: endpoint.to_listener()?,
            },
            Self::Listener(ListenerCommand::Remove { endpoint }) => Request::ListenerRemove {
                endpoint: endpoint.clone(),
            },
            Self::Resolve { namespace, path } => Request::Resolve {
                namespace: namespace_name(namespace)?,
                path: path.clone(),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser as _;
    use voidport_control::{
        IdMapping, IdSentinel, Listener, NamespaceName, NamespaceSpec, OwnershipSpec, Request,
        Rule, ShareMode, UnmappedPolicy, XattrRule, XattrVerdict,
    };

    use crate::cli::Cli;

    fn parse(arguments: &[&str]) -> Cli {
        Cli::try_parse_from(arguments).expect("valid command line")
    }

    #[test]
    fn every_operation_has_a_subcommand() {
        let commands: Vec<&[&str]> = vec![
            &["voidport-ctl", "info"],
            &["voidport-ctl", "namespace", "list"],
            &["voidport-ctl", "namespace", "show", "p"],
            &["voidport-ctl", "namespace", "create", "p"],
            &["voidport-ctl", "namespace", "delete", "p"],
            &["voidport-ctl", "rule", "add", "p", "/a", "--mode", "rw"],
            &["voidport-ctl", "rule", "remove", "p", "/a"],
            &[
                "voidport-ctl",
                "xattr",
                "add",
                "p",
                "user.*",
                "--write",
                "deny",
            ],
            &["voidport-ctl", "xattr", "remove", "p", "user.*"],
            &[
                "voidport-ctl",
                "ownership",
                "set",
                "p",
                "--ownership",
                "passthrough",
            ],
            &[
                "voidport-ctl",
                "permission",
                "set",
                "p",
                "--mode",
                "passthrough",
            ],
            &[
                "voidport-ctl",
                "direct-io",
                "set",
                "p",
                "--posture",
                "passthrough",
            ],
            &["voidport-ctl", "privileged-bits", "enable", "p"],
            &["voidport-ctl", "auth", "set", "p", "--mode", "none"],
            &["voidport-ctl", "session", "list"],
            &["voidport-ctl", "session", "list", "--once-disconnected"],
            &[
                "voidport-ctl",
                "listener",
                "add",
                "--addr",
                "127.0.0.1:9000",
            ],
            &["voidport-ctl", "listener", "remove", "127.0.0.1:9000"],
            &["voidport-ctl", "resolve", "p", "/a"],
        ];
        let operations: Vec<&str> = commands
            .iter()
            .map(|arguments| {
                parse(arguments)
                    .command
                    .to_request()
                    .expect("valid request")
                    .operation()
            })
            .collect();
        assert_eq!(operations, voidport_control::CALLS);
    }

    #[test]
    fn the_privileged_bits_commands_are_one_operation_with_two_values() {
        for (command, enabled) in [("enable", true), ("disable", false)] {
            let request = parse(&["voidport-ctl", "privileged-bits", command, "p"])
                .command
                .to_request()
                .expect("valid request");
            assert_eq!(request.operation(), "privileged-bits-set");
            let voidport_control::Request::PrivilegedBitsSet { enabled: sent, .. } = request else {
                panic!("{command} does not set the switch");
            };
            assert_eq!(sent, enabled);
        }
    }

    #[test]
    fn listener_add_carries_one_transport_and_listing_reuses_server_info() {
        let cases: [(&[&str], Listener); 4] = [
            (
                &["voidport-ctl", "listener", "add", "--addr", "0.0.0.0:9000"],
                Listener::Tcp {
                    addr: "0.0.0.0:9000".parse().expect("valid address"),
                },
            ),
            (
                &[
                    "voidport-ctl",
                    "listener",
                    "add",
                    "--unix",
                    "/run/data.sock",
                ],
                Listener::Unix {
                    path: PathBuf::from("/run/data.sock"),
                },
            ),
            (
                &["voidport-ctl", "listener", "add", "--vsock", "1024"],
                Listener::vsock(1024),
            ),
            (
                &[
                    "voidport-ctl",
                    "listener",
                    "add",
                    "--vhost-user",
                    "/run/vhost-user.sock",
                ],
                Listener::VhostUser {
                    path: PathBuf::from("/run/vhost-user.sock"),
                },
            ),
        ];
        for (arguments, expected) in cases {
            let request = parse(arguments)
                .command
                .to_request()
                .expect("valid request");
            assert_eq!(request, Request::ListenerAdd { listener: expected });
        }

        assert_eq!(
            parse(&["voidport-ctl", "listener", "list"])
                .command
                .to_request()
                .expect("valid request"),
            Request::ServerInfo {}
        );

        assert!(
            Cli::try_parse_from([
                "voidport-ctl",
                "listener",
                "add",
                "--addr",
                "0.0.0.0:1",
                "--vsock",
                "1024",
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["voidport-ctl", "listener", "add"]).is_err());
    }

    #[test]
    fn xattr_rules_are_keyed_by_their_match_and_state_the_verdicts_given() {
        let both = parse(&[
            "voidport-ctl",
            "xattr",
            "add",
            "p",
            "user.*",
            "--read",
            "allow",
            "--write",
            "deny",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            both,
            Request::XattrAdd {
                namespace: NamespaceName::new("p").expect("valid"),
                rule: XattrRule::new("user.*")
                    .with_read(XattrVerdict::Allow)
                    .with_write(XattrVerdict::Deny),
            }
        );

        let one = parse(&["voidport-ctl", "xattr", "add", "p", "*", "--write", "deny"])
            .command
            .to_request()
            .expect("valid request");
        assert_eq!(
            one,
            Request::XattrAdd {
                namespace: NamespaceName::new("p").expect("valid"),
                rule: XattrRule::new("*").with_write(XattrVerdict::Deny),
            }
        );

        let refused = parse(&["voidport-ctl", "xattr", "add", "p", "user.*"])
            .command
            .to_request()
            .expect_err("a rule states a verdict");
        assert!(refused.to_string().contains("--read"), "{refused}");
        assert!(refused.to_string().contains("--write"), "{refused}");

        assert_eq!(
            parse(&["voidport-ctl", "xattr", "remove", "p", "user.*"])
                .command
                .to_request()
                .expect("valid request"),
            Request::XattrRemove {
                namespace: NamespaceName::new("p").expect("valid"),
                r#match: "user.*".to_owned(),
            }
        );

        assert_eq!(
            parse(&["voidport-ctl", "xattr", "list", "p"])
                .command
                .to_request()
                .expect("valid request"),
            Request::NamespaceShow {
                name: NamespaceName::new("p").expect("valid"),
            }
        );

        assert!(
            Cli::try_parse_from(["voidport-ctl", "xattr", "add", "p", "*", "--read", "maybe"])
                .is_err(),
            "a verdict the schema does not define is refused at the command line"
        );
    }

    #[test]
    fn rules_carry_their_mode_and_optional_target() {
        let request = parse(&[
            "voidport-ctl",
            "rule",
            "add",
            "p",
            "/project",
            "--mode",
            "rw",
            "--target",
            "project",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            request,
            Request::RuleAdd {
                namespace: NamespaceName::new("p").expect("valid"),
                rule: Rule::new("/project", ShareMode::Rw).with_target("project"),
            }
        );

        let hidden = parse(&[
            "voidport-ctl",
            "rule",
            "add",
            "p",
            "/a/*",
            "--mode",
            "hidden",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            hidden,
            Request::RuleAdd {
                namespace: NamespaceName::new("p").expect("valid"),
                rule: Rule::new("/a/*", ShareMode::Hidden),
            }
        );
    }

    #[test]
    fn a_pattern_rule_is_a_path_and_a_match_on_both_commands() {
        let added = parse(&[
            "voidport-ctl",
            "rule",
            "add",
            "p",
            "/a",
            "--mode",
            "rw",
            "--match",
            "project-*",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            added,
            Request::RuleAdd {
                namespace: NamespaceName::new("p").expect("valid"),
                rule: Rule::new("/a", ShareMode::Rw).with_match("project-*"),
            }
        );

        let removed = parse(&[
            "voidport-ctl",
            "rule",
            "remove",
            "p",
            "/a",
            "--match",
            "project-*",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            removed,
            Request::RuleRemove {
                namespace: NamespaceName::new("p").expect("valid"),
                path: "/a".to_owned(),
                r#match: Some("project-*".to_owned()),
                names_file: None,
            }
        );

        let plain = parse(&["voidport-ctl", "rule", "remove", "p", "/a"])
            .command
            .to_request()
            .expect("valid request");
        assert_eq!(
            plain,
            Request::RuleRemove {
                namespace: NamespaceName::new("p").expect("valid"),
                path: "/a".to_owned(),
                r#match: None,
                names_file: None,
            }
        );
    }

    #[test]
    fn an_allowlist_rule_is_a_path_and_a_names_file_on_both_commands() {
        let added = parse(&[
            "voidport-ctl",
            "rule",
            "add",
            "vm",
            "/nix/store",
            "--mode",
            "ro",
            "--target",
            "/nix/store",
            "--names-file",
            "closure/store-paths",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            added,
            Request::RuleAdd {
                namespace: NamespaceName::new("vm").expect("valid"),
                rule: Rule::new("/nix/store", ShareMode::Ro)
                    .with_target("/nix/store")
                    .with_names_file("closure/store-paths"),
            }
        );

        let removed = parse(&[
            "voidport-ctl",
            "rule",
            "remove",
            "vm",
            "/nix/store",
            "--names-file",
            "closure/store-paths",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            removed,
            Request::RuleRemove {
                namespace: NamespaceName::new("vm").expect("valid"),
                path: "/nix/store".to_owned(),
                r#match: None,
                names_file: Some("closure/store-paths".to_owned()),
            }
        );
    }

    #[test]
    fn an_immutable_rule_is_read_only_with_or_without_mode_ro() {
        for mode in [&[][..], &["--mode", "ro"][..]] {
            let arguments = [
                &["voidport-ctl", "rule", "add", "vm", "/nix/store"][..],
                mode,
                &["--immutable", "--target", "/nix/store"][..],
            ]
            .concat();
            let added = parse(&arguments)
                .command
                .to_request()
                .expect("valid request");
            assert_eq!(
                added,
                Request::RuleAdd {
                    namespace: NamespaceName::new("vm").expect("valid"),
                    rule: Rule::new("/nix/store", ShareMode::Immutable).with_target("/nix/store"),
                },
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn an_immutable_rule_refuses_a_writable_or_hidden_mode() {
        for mode in ["rw", "hidden"] {
            let refused = parse(&[
                "voidport-ctl",
                "rule",
                "add",
                "vm",
                "/nix/store",
                "--mode",
                mode,
                "--immutable",
            ])
            .command
            .to_request();
            assert!(refused.is_err(), "--mode {mode} --immutable");
        }
    }

    #[test]
    fn a_rule_without_a_mode_is_refused_unless_immutable() {
        let parsed = Cli::try_parse_from(["voidport-ctl", "rule", "add", "vm", "/a"]);
        assert!(parsed.is_err(), "a rule states its mode");
    }

    #[test]
    fn a_names_file_and_a_match_are_refused_together() {
        for command in [
            &[
                "voidport-ctl",
                "rule",
                "add",
                "vm",
                "/nix/store",
                "--mode",
                "ro",
                "--names-file",
                "store-paths",
                "--match",
                "x-*",
            ][..],
            &[
                "voidport-ctl",
                "rule",
                "remove",
                "vm",
                "/nix/store",
                "--names-file",
                "store-paths",
                "--match",
                "x-*",
            ][..],
        ] {
            let refused = Cli::try_parse_from(command).expect_err("the two select children apart");
            assert_eq!(
                refused.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{refused}"
            );
        }
    }

    #[test]
    fn ownership_flags_build_each_mode() {
        let mapped = parse(&[
            "voidport-ctl",
            "ownership",
            "set",
            "p",
            "--ownership",
            "map",
            "--uid-map",
            "uid:0",
            "--uid-map",
            "1001:1",
            "--gid-map",
            "gid:0",
            "--unmapped",
            "hide",
            "--squash-uid",
            "7",
            "--squash-gid",
            "8",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            mapped,
            Request::OwnershipSet {
                namespace: NamespaceName::new("p").expect("valid"),
                ownership: OwnershipSpec::Map {
                    unmapped: UnmappedPolicy::Hide,
                    squash_uid: 7,
                    squash_gid: 8,
                    uid_map: vec![
                        IdMapping::new(IdSentinel::Uid, 0),
                        IdMapping::new(1001u32, 1),
                    ],
                    gid_map: vec![IdMapping::new(IdSentinel::Gid, 0)],
                },
            }
        );

        let fixed = parse(&[
            "voidport-ctl",
            "ownership",
            "set",
            "p",
            "--ownership",
            "static",
            "--static-uid",
            "0",
            "--static-gid",
            "0",
        ])
        .command
        .to_request()
        .expect("valid request");
        assert_eq!(
            fixed,
            Request::OwnershipSet {
                namespace: NamespaceName::new("p").expect("valid"),
                ownership: OwnershipSpec::Static { uid: 0, gid: 0 },
            }
        );
    }

    #[test]
    fn inconsistent_ownership_flags_are_refused_before_a_round_trip() {
        let cases: Vec<&[&str]> = vec![
            &[
                "voidport-ctl",
                "ownership",
                "set",
                "p",
                "--ownership",
                "static",
            ],
            &[
                "voidport-ctl",
                "ownership",
                "set",
                "p",
                "--ownership",
                "passthrough",
                "--unmapped",
                "hide",
            ],
            &[
                "voidport-ctl",
                "ownership",
                "set",
                "p",
                "--ownership",
                "map",
                "--static-uid",
                "0",
            ],
            &["voidport-ctl", "ownership", "set", "p"],
            &[
                "voidport-ctl",
                "namespace",
                "create",
                "p",
                "--uid-map",
                "uid:0",
            ],
        ];
        for arguments in cases {
            assert!(
                parse(arguments).command.to_request().is_err(),
                "expected {arguments:?} to be refused"
            );
        }
    }

    #[test]
    fn a_create_without_ownership_flags_defaults_to_passthrough() {
        let request = parse(&["voidport-ctl", "namespace", "create", "p"])
            .command
            .to_request()
            .expect("valid request");
        assert_eq!(
            request,
            Request::NamespaceCreate {
                namespace: NamespaceSpec::new(NamespaceName::new("p").expect("valid")),
            }
        );
    }

    #[test]
    fn an_invalid_namespace_name_is_caught_locally() {
        let error = parse(&["voidport-ctl", "namespace", "show", "a/b"])
            .command
            .to_request()
            .expect_err("invalid name");
        assert!(error.to_string().contains("separator"), "{error}");
    }

    #[test]
    fn namespace_create_metadata_flags_build_each_backend_and_reject_mismatched_path() {
        let sqlite_with_path = parse(&[
            "voidport-ctl",
            "namespace",
            "create",
            "p",
            "--metadata",
            "sqlite",
            "--metadata-path",
            "/var/lib/voidport/meta/p.db",
        ])
        .command
        .to_request()
        .expect("valid sqlite metadata");
        assert_eq!(
            sqlite_with_path,
            Request::NamespaceCreate {
                namespace: voidport_control::NamespaceSpec {
                    metadata: voidport_control::MetadataSpec::Sqlite {
                        path: Some("/var/lib/voidport/meta/p.db".to_owned()),
                    },
                    ..NamespaceSpec::new(NamespaceName::new("p").expect("valid"))
                },
            }
        );

        let xattr = parse(&[
            "voidport-ctl",
            "namespace",
            "create",
            "p",
            "--metadata",
            "xattr",
        ])
        .command
        .to_request()
        .expect("valid xattr metadata");
        assert_eq!(
            xattr,
            Request::NamespaceCreate {
                namespace: voidport_control::NamespaceSpec {
                    metadata: voidport_control::MetadataSpec::Xattr {},
                    ..NamespaceSpec::new(NamespaceName::new("p").expect("valid"))
                },
            }
        );

        let none = parse(&[
            "voidport-ctl",
            "namespace",
            "create",
            "p",
            "--metadata",
            "none",
        ])
        .command
        .to_request()
        .expect("valid none metadata");
        assert_eq!(
            none,
            Request::NamespaceCreate {
                namespace: voidport_control::NamespaceSpec {
                    metadata: voidport_control::MetadataSpec::None {},
                    ..NamespaceSpec::new(NamespaceName::new("p").expect("valid"))
                },
            }
        );

        for backend in ["xattr", "none"] {
            let refused = parse(&[
                "voidport-ctl",
                "namespace",
                "create",
                "p",
                "--metadata",
                backend,
                "--metadata-path",
                "/tmp/bad.db",
            ])
            .command
            .to_request();
            assert!(
                refused.is_err(),
                "--metadata {backend} with --metadata-path"
            );
        }
    }
}
