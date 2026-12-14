use std::sync::Arc;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use voidport_control::client::ClientError;
use voidport_control::{
    AuthMode, ControlError, ErrorCode, HostDirectIo, IdMapping, IdSentinel, ListenerInfo,
    NamespaceName, NamespaceSpec, NamespaceSummary, OwnershipMode, OwnershipSpec, PermissionMode,
    Rule, SessionSummary, ShareMode, UnmappedPolicy,
};
use voidport_inotify::{WaitError, WaitStep};
use voidport_tui::event::{Retry, Shortage};
use voidport_tui::model::form::{Form, FormError};
use voidport_tui::model::logs::Watch;
use voidport_tui::model::view::View;
use voidport_tui::model::{
    Changes, Confirm, Connection, Dialog, LaunchNotes, MIN_HEIGHT, MIN_WIDTH, Mode, Model, Outage,
    Screen, ServerFacts, Status,
};
use voidport_tui::render;
use voidport_tui::tail::{Ended, WatchError, WatchStep};

fn frame(model: &Model, width: u16, height: u16) -> String {
    let mut terminal = Terminal::new(TestBackend::new(width, height)).expect("a test backend");
    terminal
        .draw(|frame| render::draw(frame, model))
        .map(drop)
        .expect("the frame draws");
    let buffer = terminal.backend().buffer().clone();
    let area = buffer.area;
    (0..area.height)
        .map(|y| {
            (0..area.width)
                .map(|x| buffer[(x, y)].symbol().to_owned())
                .collect::<String>()
                .trim_end()
                .to_owned()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn drawn(model: &Model) -> String {
    frame(model, 110, 30)
}

fn name(raw: &str) -> NamespaceName {
    NamespaceName::new(raw).expect("valid namespace name")
}

const INTERFACE_LOG: &str = "/var/lib/voidport/tui.log";

fn model() -> Model {
    let mut model = Model::new(
        Mode::Attach,
        "/run/voidport/control.sock",
        INTERFACE_LOG,
        None,
    );
    model.connection = Connection::Connected;
    model.version = Some("0.1.0".to_owned());
    model.size = (110, 30);
    model
}

fn with_server(model: &mut Model) {
    model.server = View::Ready(ServerFacts {
        version: "0.1.0".to_owned(),
        state_file: "/srv/voidport/state.toml".to_owned(),
        control_socket: "/srv/voidport/control.sock".to_owned(),
        namespaces: 2,
        listeners: vec![
            ListenerInfo::new("tcp", "127.0.0.1:40404"),
            ListenerInfo::new("unix", "/srv/voidport/data.sock"),
        ],
        log_file: Some("/srv/voidport/voidportd.log".to_owned()),
    });
    model.sessions = View::Ready(vec![session(7)]);
}

fn session(id: u64) -> SessionSummary {
    SessionSummary {
        id,
        namespace: name("project"),
        subpath: "/project".to_owned(),
        transport: "tcp".to_owned(),
        peer: "127.0.0.1:52020".to_owned(),
        connections: 3,
        nodes: 12,
        handles: 2,
        subscribed: true,
    }
}

fn namespaces(model: &mut Model) {
    model.namespaces = View::Ready(vec![
        NamespaceSummary {
            name: name("alpha"),
            ownership: OwnershipMode::Passthrough,
            permission: PermissionMode::Passthrough,
            direct_io: HostDirectIo::Cached,
            auth: AuthMode::None,
            rules: 1,
        },
        NamespaceSummary {
            name: name("project"),
            ownership: OwnershipMode::Map,
            permission: PermissionMode::Passthrough,
            direct_io: HostDirectIo::Cached,
            auth: AuthMode::None,
            rules: 3,
        },
    ]);
    model.namespace_selection.select("project");
}

fn namespace(model: &mut Model) {
    namespaces(model);
    model.namespace = View::Ready(NamespaceSpec {
        ownership: OwnershipSpec::Map {
            unmapped: UnmappedPolicy::Hide,
            squash_uid: 65534,
            squash_gid: 65533,
            uid_map: vec![IdMapping::new(IdSentinel::Uid, 0)],
            gid_map: Vec::new(),
        },
        rules: vec![
            Rule::new("/project", ShareMode::Rw).with_target("/srv/project"),
            Rule::new("/project/secret", ShareMode::Hidden),
            Rule::new("/project", ShareMode::Ro).with_match("docs-*"),
        ],
        ..NamespaceSpec::new(name("project"))
    });
    "passthrough".clone_into(&mut model.modes.permission);
    "none".clone_into(&mut model.modes.auth);
    model.rule_selection.select("/project");
}

#[test]
fn the_overview_shows_the_server_its_endpoints_and_its_sessions() {
    let mut model = model();
    with_server(&mut model);
    let rendered = drawn(&model);
    assert!(rendered.contains("Overview"), "{rendered}");
    assert!(rendered.contains("0.1.0"), "{rendered}");
    assert!(rendered.contains("/srv/voidport/state.toml"), "{rendered}");
    assert!(
        rendered.contains("/srv/voidport/control.sock"),
        "{rendered}"
    );
    assert!(rendered.contains("tcp 127.0.0.1:40404"), "{rendered}");
    assert!(
        rendered.contains("unix /srv/voidport/data.sock"),
        "{rendered}"
    );
    for listener in &model.server.ready().expect("read").listeners {
        assert!(rendered.contains(&listener.to_string()), "{rendered}");
    }
    assert!(rendered.contains("sessions        1"), "{rendered}");
    assert!(
        rendered.contains("quitting leaves this server serving"),
        "{rendered}"
    );
}

#[test]
fn the_overview_shows_a_seeded_launchs_mount_commands_and_auth_note() {
    let mut model = Model::new(
        Mode::Serving,
        "/srv/voidport/control.sock",
        INTERFACE_LOG,
        Some(LaunchNotes {
            namespace: "share".to_owned(),
            mounts: vec![
                "voidport mount voidport://127.0.0.1:40404/@share /mnt/share".to_owned(),
                "voidport mount voidport+unix://%2Fsrv%2Fdata.sock/@share /mnt/share".to_owned(),
            ],
            control_command: "voidport-ctl --socket /srv/voidport/control.sock info".to_owned(),
            auth_note: Some(
                "auth is \"none\": see the Security section of the voidport README.".to_owned(),
            ),
        }),
    );
    model.connection = Connection::Connected;
    with_server(&mut model);
    let rendered = drawn(&model);
    assert!(
        rendered.contains("voidport mount voidport://127.0.0.1:40404/@share /mnt/share"),
        "{rendered}"
    );
    assert!(
        rendered.contains("voidport+unix://%2Fsrv%2Fdata.sock"),
        "{rendered}"
    );
    assert!(
        rendered.contains("voidport-ctl --socket /srv/voidport/control.sock info"),
        "{rendered}"
    );
    assert!(rendered.contains("README"), "{rendered}");
    assert!(
        rendered.contains("quitting shuts this server down"),
        "{rendered}"
    );
}

#[test]
fn the_namespace_list_shows_every_column_and_marks_the_selection() {
    let mut model = model();
    model.screen = Screen::Namespaces;
    namespaces(&mut model);
    let rendered = drawn(&model);
    assert!(rendered.contains("NAME"), "{rendered}");
    assert!(rendered.contains("OWNERSHIP"), "{rendered}");
    assert!(rendered.contains("PERMISSION"), "{rendered}");
    assert!(rendered.contains("AUTH"), "{rendered}");
    assert!(rendered.contains("RULES"), "{rendered}");
    assert!(rendered.contains("alpha"), "{rendered}");
    assert!(rendered.contains("project"), "{rendered}");
    assert!(rendered.contains("map"), "{rendered}");
    assert!(rendered.contains("n: create, d: delete"), "{rendered}");
}

#[test]
fn an_empty_or_unread_list_says_which_it_is() {
    let mut model = model();
    model.screen = Screen::Namespaces;
    model.namespaces = View::Ready(Vec::new());
    assert!(drawn(&model).contains("no namespaces"));

    model.namespaces = View::Failed("the socket died".to_owned());
    let rendered = drawn(&model);
    assert!(
        rendered.contains("failed to load view from voidportd"),
        "{rendered}"
    );
    assert!(rendered.contains("the socket died"), "{rendered}");
    assert!(rendered.contains(INTERFACE_LOG), "{rendered}");

    model.namespaces = View::Loading;
    assert!(drawn(&model).contains("loading…"));
}

#[test]
fn the_rule_list_shows_modes_keys_and_targets() {
    let mut model = model();
    model.screen = Screen::Rules;
    namespace(&mut model);
    let rendered = drawn(&model);
    assert!(rendered.contains("namespace \"project\""), "{rendered}");
    assert!(rendered.contains("MODE"), "{rendered}");
    assert!(rendered.contains("rw"), "{rendered}");
    assert!(rendered.contains("/srv/project"), "{rendered}");
    assert!(rendered.contains("hidden"), "{rendered}");
    assert!(rendered.contains("/project/secret"), "{rendered}");
    assert!(rendered.contains("/project --match 'docs-*'"), "{rendered}");
    assert!(rendered.contains("a: add, d: remove"), "{rendered}");
}

#[test]
fn the_ownership_screen_shows_the_whole_policy_with_sentinels_intact() {
    let mut model = model();
    model.screen = Screen::Ownership;
    namespace(&mut model);
    let rendered = drawn(&model);
    assert!(rendered.contains("mode        map"), "{rendered}");
    assert!(rendered.contains("unmapped    hide"), "{rendered}");
    assert!(
        rendered.contains("squash      uid 65534, gid 65533"),
        "{rendered}"
    );
    assert!(rendered.contains("uid map     uid->0"), "{rendered}");
    assert!(rendered.contains("gid map     empty"), "{rendered}");

    model.namespace = View::Ready(NamespaceSpec {
        ownership: OwnershipSpec::Static { uid: 1, gid: 2 },
        ..NamespaceSpec::new(name("project"))
    });
    assert!(drawn(&model).contains("static      uid 1, gid 2"));
}

#[test]
fn the_mode_screen_shows_the_server_value_beside_the_one_to_apply() {
    let mut model = model();
    model.screen = Screen::Modes;
    namespace(&mut model);
    let rendered = drawn(&model);
    assert!(rendered.contains("SETTING"), "{rendered}");
    assert!(rendered.contains("SERVER"), "{rendered}");
    assert!(rendered.contains("TO APPLY"), "{rendered}");
    assert!(rendered.contains("permission"), "{rendered}");
    assert!(rendered.contains("passthrough"), "{rendered}");
    assert!(rendered.contains("auth"), "{rendered}");
    assert!(rendered.contains("none"), "{rendered}");
    assert!(
        rendered.contains("Space: change, Enter: apply"),
        "{rendered}"
    );
}

#[test]
fn the_session_list_shows_one_row_per_mount() {
    let mut model = model();
    model.screen = Screen::Sessions;
    model.sessions = View::Ready(vec![session(7), session(8)]);
    model.session_selection.select("8");
    let rendered = drawn(&model);
    assert!(rendered.contains("NAMESPACE"), "{rendered}");
    assert!(rendered.contains("HANDLES"), "{rendered}");
    assert!(rendered.contains("CONNS"), "{rendered}");
    assert!(rendered.contains("127.0.0.1:52020"), "{rendered}");
    assert!(rendered.contains("/project"), "{rendered}");
    let row = rendered
        .lines()
        .find(|line| line.contains("127.0.0.1:52020"))
        .expect("a session row");
    let columns: Vec<&str> = row
        .split_whitespace()
        .filter(|column| column.chars().any(char::is_alphanumeric))
        .collect();
    let peer = columns
        .iter()
        .position(|column| *column == "127.0.0.1:52020")
        .expect("the peer column");
    assert_eq!(columns[peer + 1], "3", "the connection count: {rendered}");

    model.sessions = View::Ready(Vec::new());
    assert!(drawn(&model).contains("no sessions"));
}

#[test]
fn a_long_list_scrolls_so_the_selection_stays_visible() {
    let mut model = model();
    model.screen = Screen::Sessions;
    model.sessions = View::Ready((1..=60).map(session).collect());
    model.session_selection.select("60");
    let rendered = drawn(&model);
    assert!(rendered.contains("│60     project"), "{rendered}");
    assert!(
        !rendered.contains("│1      project"),
        "the window moved past the first row:\n{rendered}"
    );
}

#[test]
fn the_logs_screen_shows_the_tail_it_holds_and_names_the_file() {
    let mut model = model();
    with_server(&mut model);
    model.screen = Screen::Logs;
    model.logs.append(vec![
        "2026-08-16T10:11:12.345678Z  INFO voidportd: voidportd started".to_owned(),
        "2026-08-16T10:11:13.000000Z  WARN voidportd: a listener went away".to_owned(),
    ]);

    let rendered = drawn(&model);
    assert!(rendered.contains("Logs"), "{rendered}");
    assert!(
        rendered.contains("watching /srv/voidport/voidportd.log"),
        "{rendered}"
    );
    assert!(rendered.contains("following"), "{rendered}");
    assert!(rendered.contains("level >= trace"), "{rendered}");
    assert!(rendered.contains("voidportd started"), "{rendered}");
    assert!(rendered.contains("a listener went away"), "{rendered}");

    model.logs.append(vec![
        "2026-08-16T10:11:14.000000Z  INFO voidportd: and then this".to_owned(),
    ]);
    model.logs.scroll(1);
    let rendered = drawn(&model);
    assert!(rendered.contains("1 lines up, f: follow"), "{rendered}");
    assert!(!rendered.contains("and then this"), "{rendered}");
}

#[test]
fn a_log_file_that_cannot_be_read_is_named_not_worked_around() {
    let mut model = model();
    with_server(&mut model);
    model.screen = Screen::Logs;
    model.logs.trouble = Some("No such file or directory (os error 2)".to_owned());

    let rendered = drawn(&model);
    assert!(rendered.contains("failed to read log file"), "{rendered}");
    assert!(rendered.contains("os error 2"), "{rendered}");
    assert!(rendered.contains(INTERFACE_LOG), "{rendered}");
}

#[test]
fn a_server_that_names_no_log_file_says_so() {
    let mut model = model();
    with_server(&mut model);
    model.screen = Screen::Logs;
    let mut facts = model.server.ready().expect("read").clone();
    facts.log_file = None;
    model.server = View::Ready(facts);

    let rendered = drawn(&model);
    assert!(
        rendered.contains("no server log file configured"),
        "{rendered}"
    );
    assert!(rendered.contains("stderr"), "{rendered}");
}

#[test]
fn a_filter_is_shown_while_it_is_in_force() {
    let mut model = model();
    model.screen = Screen::Namespaces;
    namespaces(&mut model);
    model.namespace_selection.start_filter();
    for character in "pro".chars() {
        model.namespace_selection.push_filter(character);
    }
    let rendered = drawn(&model);
    assert!(rendered.contains("/pro_"), "{rendered}");
    assert!(rendered.contains("project"), "{rendered}");
    assert!(!rendered.contains("alpha"), "{rendered}");
}

#[test]
fn the_help_overlay_lists_every_binding() {
    let mut model = model();
    model.help = true;
    let height =
        u16::try_from(voidport_tui::keys::help_rows() * 2 + 10).expect("a drawable height");
    let rendered = frame(&model, 110, height);
    for binding in voidport_tui::keys::BINDINGS {
        assert!(
            rendered.contains(binding.action.label()),
            "Help does not mention {:?}:\n{rendered}",
            binding.action
        );
    }
    assert!(rendered.contains("Ctrl-C"), "{rendered}");
    assert!(rendered.contains("any character"), "{rendered}");
}

#[test]
fn the_help_overlay_scrolls_so_every_binding_is_reachable_at_the_minimum_size() {
    let mut model = model();
    model.size = (MIN_WIDTH, MIN_HEIGHT);
    model.help = true;

    let rows = voidport_tui::keys::help_rows();
    let mut seen = String::new();
    for scroll in 0..rows {
        model.help_scroll = scroll;
        seen.push_str(&frame(&model, MIN_WIDTH, MIN_HEIGHT));
        seen.push('\n');
    }
    for binding in voidport_tui::keys::BINDINGS {
        assert!(
            seen.contains(binding.action.label()),
            "{:?} cannot be read at {MIN_WIDTH}x{MIN_HEIGHT} at any scroll position",
            binding.action
        );
    }

    let order = voidport_tui::keys::HELP_ORDER;
    let first = *order.first().expect("Help lists something");
    let last = voidport_tui::keys::bindings(*order.last().expect("Help lists something"))
        .last()
        .expect("the last context has bindings")
        .action
        .label();

    model.help_scroll = 0;
    let top = frame(&model, MIN_WIDTH, MIN_HEIGHT);
    assert!(top.contains("line 1 of"), "{top}");
    assert!(top.contains(first.title()), "{top}");
    assert!(
        !top.contains(last),
        "the whole list fitted, so this size proves nothing about scrolling:\n{top}"
    );

    model.help_scroll = rows - 1;
    let bottom = frame(&model, MIN_WIDTH, MIN_HEIGHT);
    assert!(bottom.contains(last), "{bottom}");
}

#[test]
fn a_form_shows_its_fields_its_hint_and_its_error() {
    let mut model = model();
    model.screen = Screen::Namespaces;
    namespaces(&mut model);
    let mut form = Form::rule_add(name("project"));
    form.error = Some(FormError::RuleWithoutPath);
    model.dialog = Some(Dialog::Form(form));
    let rendered = drawn(&model);
    assert!(rendered.contains("Add rule to \"project\""), "{rendered}");
    assert!(rendered.contains("path"), "{rendered}");
    assert!(rendered.contains("mode"), "{rendered}");
    assert!(rendered.contains("target"), "{rendered}");
    assert!(rendered.contains("a rule needs a path"), "{rendered}");
    assert!(rendered.contains("Enter: submit"), "{rendered}");
}

#[test]
fn a_confirmation_asks_in_words() {
    let mut model = model();
    model.screen = Screen::Namespaces;
    namespaces(&mut model);
    model.dialog = Some(Dialog::Confirm(Confirm {
        prompt: "Delete namespace \"project\"?".to_owned(),
        description: "delete namespace \"project\"".to_owned(),
        request: voidport_control::Request::NamespaceDelete {
            name: name("project"),
        },
    }));
    let rendered = drawn(&model);
    assert!(rendered.contains("Delete namespace"), "{rendered}");
    assert!(rendered.contains("y: yes"), "{rendered}");
}

#[test]
fn the_status_line_carries_the_socket_the_version_and_the_last_outcome() {
    let mut model = model();
    model.status = Status::failure("not-found: no namespace \"gone\"");
    let rendered = drawn(&model);
    assert!(
        rendered.contains("/run/voidport/control.sock"),
        "{rendered}"
    );
    assert!(rendered.contains("voidportd 0.1.0"), "{rendered}");
    assert!(rendered.contains("no namespace"), "{rendered}");
}

fn unwrapped(rendered: &str) -> String {
    rendered
        .lines()
        .map(|line| line.trim_matches('│').trim())
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn a_lost_connection_banners_above_the_body() {
    let mut model = model();
    model.connection = Connection::Lost(Outage {
        cause: Arc::new(ClientError::Connect {
            socket: "/run/voidport/control.sock".into(),
            source: std::io::Error::other("the socket died"),
        }),
        failed: 3,
        widest: true,
        unwatched: true,
    });
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("disconnected from voidportd"), "{rendered}");
    assert!(text.contains("3 reconnect attempts failed"), "{rendered}");
    assert!(text.contains("socket directory watch failed"), "{rendered}");
    assert!(text.contains("the socket died"), "{rendered}");
    assert!(text.contains(INTERFACE_LOG), "{rendered}");
}

#[test]
fn reconnect_and_changes_and_log_watch_failure_states_banner_with_recovery_hints() {
    let wait_error = Arc::new(WaitError {
        path: "/run/voidport/control.sock".into(),
        step: WaitStep::Poll,
        source: rustix::io::Errno::NOMEM,
    });

    let mut model = model();
    model.connection = Connection::Retrying(Retry {
        cause: Arc::clone(&wait_error),
        shortage: Shortage::Memory,
        tries: 2,
        widest: true,
    });
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("socket wait failed 2 times"), "{rendered}");
    assert!(text.contains("free memory"), "{rendered}");
    assert!(text.contains(INTERFACE_LOG), "{rendered}");

    model.connection = Connection::Stopped(Arc::clone(&wait_error));
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("reconnecting stopped"), "{rendered}");
    assert!(text.contains("press r to reconnect"), "{rendered}");
    assert!(text.contains(INTERFACE_LOG), "{rendered}");

    model.connection = Connection::Connected;
    model.changes = Changes::NotFollowing {
        cause: Arc::new(ClientError::SubscribeRefused(ControlError {
            code: ErrorCode::UnknownOperation,
            message: "unknown".to_owned(),
        })),
        ended: false,
    };
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("live updates unavailable"), "{rendered}");
    assert!(
        text.contains("does not support change subscriptions"),
        "{rendered}"
    );
    assert!(text.contains(INTERFACE_LOG), "{rendered}");

    model.changes = Changes::Following;
    with_server(&mut model);
    model.screen = Screen::Logs;
    model.logs.watch = Watch::Retrying(Retry {
        cause: Arc::new(WatchError::File {
            path: "/srv/voidport/voidportd.log".into(),
            step: WatchStep::AddWatch,
            source: rustix::io::Errno::NOSPC,
        }),
        shortage: Shortage::Watches,
        tries: 1,
        widest: false,
    });
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("log watch failed once"), "{rendered}");
    assert!(text.contains("max_user_watches"), "{rendered}");

    model.logs.watch = Watch::Stopped(Arc::new(Ended::Failed(WatchError::File {
        path: "/srv/voidport/voidportd.log".into(),
        step: WatchStep::CreateWatch,
        source: rustix::io::Errno::ACCESS,
    })));
    let rendered = drawn(&model);
    let text = unwrapped(&rendered);
    assert!(text.contains("log watch stopped"), "{rendered}");
    assert!(
        text.contains("press r to restart the log watch"),
        "{rendered}"
    );
    assert!(text.contains(INTERFACE_LOG), "{rendered}");
}

#[test]
fn wrapped_banner_and_status_exceeding_height_shows_too_small_with_needed_height() {
    let mut model = model();
    model.size = (MIN_WIDTH, MIN_HEIGHT);
    model.connection = Connection::Lost(Outage {
        cause: Arc::new(ClientError::Connect {
            socket: "/run/voidport/control.sock".into(),
            source: std::io::Error::other(
                "a very long error message repeated to force wrapping across several rows "
                    .repeat(18),
            ),
        }),
        failed: 5,
        widest: true,
        unwatched: true,
    });
    let rendered = frame(&model, MIN_WIDTH, MIN_HEIGHT);
    assert!(rendered.contains("terminal too small"), "{rendered}");
    assert!(!rendered.contains("Overview"), "{rendered}");
}

#[test]
fn a_terminal_below_the_minimum_gets_the_placeholder_and_nothing_else() {
    let mut model = model();
    with_server(&mut model);
    model.size = (MIN_WIDTH - 1, MIN_HEIGHT - 1);
    let rendered = frame(&model, MIN_WIDTH - 1, MIN_HEIGHT - 1);
    assert!(rendered.contains("terminal too small"), "{rendered}");
    assert!(
        rendered.contains(&format!("at least {MIN_WIDTH}x{MIN_HEIGHT}")),
        "{rendered}"
    );
    assert!(
        !rendered.contains("Overview"),
        "a degraded layout was drawn:\n{rendered}"
    );

    model.size = (MIN_WIDTH, MIN_HEIGHT);
    let rendered = frame(&model, MIN_WIDTH, MIN_HEIGHT);
    assert!(rendered.contains("Overview"), "{rendered}");
    assert!(!rendered.contains("terminal too small"), "{rendered}");
}
