use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use voidport_control::client::ClientError;
use voidport_control::{ControlError, ErrorCode, Listener, OwnershipSpec, Request};
use voidport_tui::client::Session;
use voidport_tui::event::Event;
use voidport_tui::model::{Changes, Dialog, Screen, Tone, View};

use voidport_test_support::tui::Harness;
use voidport_test_support::{RunningServer, daemon_config};

use crate::support::{STATE, TempDir, fixture, fixture_with};

fn press(harness: &mut Harness, code: KeyCode) {
    harness.feed(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
}

fn type_text(harness: &mut Harness, text: &str) {
    for character in text.chars() {
        press(harness, KeyCode::Char(character));
    }
}

#[test]
fn attaching_reads_every_screen_and_quitting_leaves_the_server_serving() {
    let (_directory, server) = fixture("attach");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");

    assert!(
        harness.until(|model| model.server.ready().is_some()),
        "the overview never arrived: {:?}",
        harness.model.status
    );
    let facts = harness.model.server.ready().expect("read").clone();
    assert_eq!(facts.control_socket, server.socket().display().to_string());
    let tcp = facts
        .listeners
        .iter()
        .find(|listener| listener.transport == "tcp")
        .expect("the fixture binds a tcp listener");
    assert_eq!(tcp.endpoint, server.data_tcp().to_string());
    assert!(
        facts
            .listeners
            .iter()
            .any(|listener| listener.transport == "unix"),
        "{:?}",
        facts.listeners
    );

    press(&mut harness, KeyCode::Char('2'));
    assert!(harness.until(|model| model.namespaces.ready().is_some()));
    assert_eq!(harness.model.namespace_keys(), vec!["project"]);

    for (key, screen) in [
        (KeyCode::Char('3'), Screen::Rules),
        (KeyCode::Char('4'), Screen::Ownership),
        (KeyCode::Char('5'), Screen::Modes),
    ] {
        press(&mut harness, key);
        assert_eq!(harness.model.screen, screen);
        assert!(
            harness.until(|model| model.namespace_spec().is_some()),
            "{screen:?} never read its namespace"
        );
    }
    press(&mut harness, KeyCode::Char('6'));
    assert!(harness.until(|model| model.sessions.ready().is_some()));
    press(&mut harness, KeyCode::Char('1'));
    assert_eq!(harness.model.screen, Screen::Overview);

    press(&mut harness, KeyCode::Char('q'));
    assert!(harness.model.finished);
    harness.stop();

    let mut client = server.connect();
    drop(client.expect_ok(&Request::ServerInfo {}));
}

#[test]
fn the_overview_follows_a_listener_added_and_removed_while_it_watches() {
    let (directory, server) = fixture("listeners");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    assert!(
        harness.until(|model| model.server.ready().is_some()),
        "the overview never arrived: {:?}",
        harness.model.status
    );

    let path = directory.join("added.sock");
    let mut client = server.connect();
    drop(client.expect_ok(&Request::ListenerAdd {
        listener: Listener::Unix { path: path.clone() },
    }));

    let endpoint = path.display().to_string();
    let shows = |model: &voidport_tui::Model, endpoint: &str| {
        model.server.ready().is_some_and(|facts| {
            facts
                .listeners
                .iter()
                .any(|listener| listener.endpoint == endpoint)
        })
    };
    assert!(
        harness.until(|model| shows(model, &endpoint)),
        "the added listener never appeared: {:?}",
        harness
            .model
            .server
            .ready()
            .map(|facts| facts.listeners.clone())
    );

    client.apply(&Request::ListenerRemove {
        endpoint: endpoint.clone(),
    });
    assert!(
        harness.until(|model| !shows(model, &endpoint)),
        "the removed listener never went away: {:?}",
        harness
            .model
            .server
            .ready()
            .map(|facts| facts.listeners.clone())
    );

    harness.stop();
}

#[test]
fn namespace_create_and_delete_round_trip_behind_a_confirmation() {
    let (_directory, server) = fixture("namespaces");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('2'));
    assert!(harness.until(|model| model.namespaces.ready().is_some()));

    press(&mut harness, KeyCode::Char('n'));
    type_text(&mut harness, "fresh");
    press(&mut harness, KeyCode::Enter);
    assert!(
        harness.until(|model| lists_namespace(model, "fresh")),
        "the created namespace never appeared: {:?}",
        harness.model.status
    );
    assert_eq!(harness.model.status.tone(), Tone::Success);

    let mut client = server.connect();
    let listed = client.expect_ok(&Request::NamespaceList {});
    assert!(format!("{listed:?}").contains("fresh"), "{listed:?}");

    harness.model.namespace_selection.select("fresh");
    press(&mut harness, KeyCode::Char('d'));
    assert!(
        matches!(harness.model.dialog, Some(Dialog::Confirm(_))),
        "delete must ask first"
    );
    press(&mut harness, KeyCode::Char('y'));
    assert!(
        harness.until(|model| !lists_namespace(model, "fresh")),
        "the deleted namespace never went away"
    );
}

fn lists_namespace(model: &voidport_tui::Model, name: &str) -> bool {
    model.namespace_keys().iter().any(|key| key == name)
}

#[test]
fn a_rejected_creation_renders_the_servers_error_and_changes_nothing() {
    let (_directory, server) = fixture("rejected");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('2'));
    assert!(harness.until(|model| model.namespaces.ready().is_some()));
    let before = harness.model.namespace_keys();

    press(&mut harness, KeyCode::Char('n'));
    type_text(&mut harness, "project");
    press(&mut harness, KeyCode::Enter);
    assert!(
        harness.until(|model| model.status.tone() == Tone::Failure),
        "the duplicate was not refused"
    );
    assert!(
        harness.model.status.message().contains("already-exists"),
        "{:?}",
        harness.model.status
    );
    assert_eq!(harness.model.namespace_keys(), before);
}

#[test]
fn rule_add_and_remove_round_trip() {
    let (_directory, server) = fixture("rules");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('3'));
    assert!(harness.until(|model| model.namespace_spec().is_some()));
    assert_eq!(harness.model.rule_keys(), vec!["/project"]);

    press(&mut harness, KeyCode::Char('a'));
    type_text(&mut harness, "added");
    press(&mut harness, KeyCode::Tab);
    press(&mut harness, KeyCode::Tab);
    type_text(&mut harness, "data");
    press(&mut harness, KeyCode::Enter);
    assert!(
        harness.until(|model| lists_rule(model, "/added")),
        "the added rule never appeared: {:?}",
        harness.model.status
    );

    harness.model.rule_selection.select("/added");
    press(&mut harness, KeyCode::Char('d'));
    press(&mut harness, KeyCode::Char('y'));
    assert!(
        harness.until(|model| !lists_rule(model, "/added")),
        "the removed rule never went away"
    );
}

fn lists_rule(model: &voidport_tui::Model, path: &str) -> bool {
    model.rule_keys().iter().any(|key| key == path)
}

#[test]
fn the_ownership_editor_round_trips_the_whole_policy_including_sentinels() {
    let (_directory, server) = fixture("ownership");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('4'));
    assert!(harness.until(|model| model.namespace_spec().is_some()));

    press(&mut harness, KeyCode::Char('e'));
    let Some(Dialog::Form(form)) = &mut harness.model.dialog else {
        panic!("no ownership form");
    };
    form.fields[0].value = "map".to_owned();
    form.fields[1].value = "hide".to_owned();
    form.fields[4].value = "uid->0, 1001->1000".to_owned();
    form.fields[5].value = "gid->0".to_owned();
    press(&mut harness, KeyCode::Enter);

    assert!(
        harness.until(|model| matches!(
            model.namespace_spec().map(|spec| &spec.ownership),
            Some(OwnershipSpec::Map { .. })
        )),
        "the policy never landed: {:?}",
        harness.model.status
    );
    let spec = harness.model.namespace_spec().expect("read").clone();
    let OwnershipSpec::Map {
        unmapped,
        uid_map,
        gid_map,
        ..
    } = &spec.ownership
    else {
        panic!("expected a map policy");
    };
    assert_eq!(unmapped.to_string(), "hide");
    assert_eq!(uid_map.len(), 2);
    assert_eq!(
        uid_map[0].host,
        voidport_control::HostId::Sentinel(voidport_control::IdSentinel::Uid),
        "the sentinel survived the round trip unresolved"
    );
    assert_eq!(gid_map.len(), 1);

    press(&mut harness, KeyCode::Char('e'));
    let Some(Dialog::Form(form)) = &mut harness.model.dialog else {
        panic!("no ownership form");
    };
    form.fields[4].value = "1001->1000, 1002->1000".to_owned();
    press(&mut harness, KeyCode::Enter);
    assert!(
        harness.until(|model| model.status.tone() == Tone::Failure),
        "a non-injective map was accepted"
    );
    assert!(
        harness
            .model
            .status
            .message()
            .contains("invalid-configuration"),
        "{:?}",
        harness.model.status
    );
    let after = harness.model.namespace_spec().expect("read").clone();
    assert_eq!(
        after.ownership, spec.ownership,
        "a rejection leaves the view exactly as it was"
    );
}

#[test]
fn the_permission_and_auth_setters_round_trip() {
    let (_directory, server) = fixture("modes");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('5'));
    assert!(harness.until(|model| model.namespace_spec().is_some()));

    press(&mut harness, KeyCode::Enter);
    assert!(
        harness.until(|model| model.status.tone() == Tone::Success
            && model.status.message().contains("permission")),
        "the permission setter was not answered: {:?}",
        harness.model.status
    );

    press(&mut harness, KeyCode::Char('j'));
    press(&mut harness, KeyCode::Enter);
    assert!(
        harness
            .until(|model| model.status.tone() == Tone::Success
                && model.status.message().contains("auth")),
        "the auth setter was not answered: {:?}",
        harness.model.status
    );

    let mut client = server.connect();
    let shown = client.expect_ok(&Request::NamespaceShow {
        name: voidport_control::NamespaceName::new("project").expect("valid"),
    });
    let rendered = format!("{shown:?}");
    assert!(rendered.contains("Passthrough"), "{rendered}");
    assert!(rendered.contains("None"), "{rendered}");
}

#[test]
fn a_restarted_server_is_reconnected_to_and_every_view_is_re_read() {
    let (directory, mut server) = fixture("reconnect");
    let state_file = directory.join("state.toml");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    press(&mut harness, KeyCode::Char('2'));
    assert!(harness.until(|model| model.namespaces.ready().is_some()));

    server.stop();
    drop(server);
    assert!(
        harness.until(|model| !model.connection.is_connected()),
        "the loss was never noticed"
    );

    let restarted =
        RunningServer::start(&daemon_config(&state_file), &directory).expect("the server starts");
    {
        let mut client = restarted.connect();
        client.apply(&Request::NamespaceCreate {
            namespace: voidport_control::NamespaceSpec::new(
                voidport_control::NamespaceName::new("after-restart").expect("valid"),
            ),
        });
    }
    assert!(
        harness.until_served(
            || restarted.has_exited(),
            |model| model.connection.is_connected() && lists_namespace(model, "after-restart")
        ),
        "the interface never caught up with the restarted server: {:?}",
        harness.model.status
    );
}

#[test]
fn quitting_ends_the_worker_while_a_reconnection_is_pending() {
    let (_directory, mut server) = fixture("quit-while-retrying");
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");
    assert!(harness.until(|model| model.server.ready().is_some()));
    server.stop();
    drop(server);
    assert!(harness.until(|model| !model.connection.is_connected()));

    press(&mut harness, KeyCode::Char('q'));
    assert!(harness.model.finished);
    harness.stop();
    assert!(
        !harness.until(|model| model.connection.is_connected()),
        "the worker reconnected after the quit: {:?}",
        harness.model.connection
    );
}

#[test]
fn quitting_ends_a_request_that_gets_no_response() {
    let directory = TempDir::new("frozen");
    let socket = directory.join("control.sock");
    let listener = UnixListener::bind(&socket).expect("a bindable socket path");
    let (arrived, request_arrived) = std::sync::mpsc::channel();
    let frozen = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("a connection");
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let read = reader.read_line(&mut line).expect("a request line");
        assert_ne!(read, 0, "the interface sends a request");
        arrived.send(()).expect("the test waits");
        line.clear();
        reader.read_line(&mut line).expect("the end of the stream")
    });

    let mut harness = Harness::attach(&socket).expect("the control socket accepts");
    assert!(
        harness.until(|model| !matches!(model.server, View::Idle)),
        "the interface never requested server-info"
    );
    request_arrived
        .recv()
        .expect("the interface sends a request");
    press(&mut harness, KeyCode::Char('q'));
    assert!(harness.model.finished);
    harness.stop();
    assert_eq!(
        frozen.join().expect("the frozen server finishes"),
        0,
        "quitting closes the connection"
    );
}

#[test]
fn a_reply_the_client_cannot_read_is_reported_without_dropping_the_connection() {
    let directory = TempDir::new("skewed");
    let socket = directory.join("control.sock");
    let listener = UnixListener::bind(&socket).expect("a bindable socket path");
    let skewed = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("a connection");
        let reader = BufReader::new(stream.try_clone().expect("clone"));
        for line in reader.lines() {
            if line.is_err() {
                return;
            }
            if stream.write_all(b"{\"status\":\"maybe\"}\n").is_err() {
                return;
            }
        }
    });

    let mut harness = Harness::attach(&socket).expect("the control socket accepts");
    assert!(
        harness.until(|model| matches!(model.server, View::Failed(_))),
        "the unreadable answer was never reported: {:?}",
        harness.model.status
    );
    assert!(
        harness.model.connection.is_connected(),
        "one unreadable answer took the connection down: {:?}",
        harness.model.connection
    );
    harness.stop();
    skewed.join().expect("the skewed server finishes");
}

#[test]
fn a_missing_socket_fails_before_anything_is_taken_over() {
    let directory = TempDir::new("missing");
    let error =
        Session::connect(&directory.join("nothing.sock")).expect_err("nothing is listening there");
    assert!(error.to_string().contains("cannot connect"), "{error}");
}

#[test]
fn attaching_tails_the_log_file_the_server_names() {
    let scratch = TempDir::new("log-path");
    let log = scratch.join("voidportd.log");
    std::fs::write(
        &log,
        "2026-08-16T10:11:12.345678Z  INFO voidportd: started\n",
    )
    .expect("a writable log file");
    let (_directory, server) = fixture_with("logs", |config| config.with_log_file(&log));
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");

    press(&mut harness, KeyCode::Char('7'));
    assert_eq!(harness.model.screen, Screen::Logs);
    assert!(
        harness.until(|model| shows_log_line(model, "started")),
        "the log file was never tailed: {:?} {:?}",
        harness.model.log_file(),
        harness.model.logs.trouble
    );
    assert_eq!(
        harness.model.log_file(),
        Some(log.display().to_string().as_str()),
        "the path did not come from server-info"
    );

    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(&log)
        .expect("the log file reopens");
    file.write_all(b"2026-08-16T10:11:13.000000Z  WARN voidportd: something to say\n")
        .expect("the log file writes");
    drop(file);
    assert!(
        harness.until(|model| shows_log_line(model, "something to say")),
        "the tail did not follow the file"
    );
    assert!(harness.model.logs.following());
    assert_eq!(harness.model.logs.trouble, None);
    harness.stop();
}

fn shows_log_line(model: &voidport_tui::Model, text: &str) -> bool {
    model.logs.lines().any(|line| line.text.contains(text))
}

#[test]
fn an_unreadable_log_file_is_named_and_the_interface_keeps_working() {
    let scratch = TempDir::new("log-elsewhere");
    let log = scratch.join("not-on-this-machine/voidportd.log");
    let (_directory, server) = fixture_with("logs-elsewhere", |config| config.with_log_file(&log));
    let mut harness = Harness::attach(server.socket()).expect("the control socket accepts");

    press(&mut harness, KeyCode::Char('7'));
    assert!(
        harness.until(|model| model.logs.trouble.is_some()),
        "an unreadable log file said nothing"
    );
    assert_eq!(
        harness.model.log_file(),
        Some(log.display().to_string().as_str()),
        "the placeholder cannot name a path it was not given"
    );
    assert_eq!(harness.model.logs.lines().len(), 0);

    press(&mut harness, KeyCode::Char('2'));
    assert!(
        harness.until(|model| model.namespaces.ready().is_some()),
        "an unreadable log file took the interface down with it"
    );
    assert_eq!(harness.model.namespace_keys(), vec!["project"]);
    harness.stop();
}

#[test]
fn refusing_subscribe_with_unknown_operation_reports_not_following_while_refresh_still_works() {
    let directory = TempDir::new("unknown-subscribe");
    let socket = directory.join("control.sock");
    let listener = UnixListener::bind(&socket).expect("a bindable socket path");
    let requests = std::sync::Arc::new(std::sync::Mutex::new(0_usize));
    let seen = requests.clone();
    let server = std::thread::spawn(move || {
        let mut threads = Vec::new();
        for incoming in listener.incoming().take(3) {
            let Ok(mut stream) = incoming else {
                break;
            };
            let seen = seen.clone();
            threads.push(std::thread::spawn(move || {
                let reader = BufReader::new(stream.try_clone().expect("clone"));
                for line in reader.lines() {
                    let Ok(line) = line else {
                        return;
                    };
                    let reply: &[u8] = if line.contains("\"op\":\"subscribe\"") {
                        b"{\"status\":\"error\",\"error\":{\"code\":\"unknown-operation\",\"message\":\"unknown operation\"}}\n"
                    } else if line.contains("\"op\":\"server-info\"") {
                        *seen
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) += 1;
                        b"{\"status\":\"ok\",\"result\":{\"reply\":\"server-info\",\"version\":\"0.1.0\",\"state_file\":\"/tmp/state.toml\",\"control_socket\":\"/tmp/control.sock\",\"namespaces\":0,\"listeners\":[]}}\n"
                    } else {
                        b"{\"status\":\"ok\",\"result\":{\"reply\":\"session-list\",\"sessions\":[]}}\n"
                    };
                    if stream.write_all(reply).is_err() {
                        return;
                    }
                    if line.contains("\"op\":\"subscribe\"") {
                        return;
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().expect("handler joins");
        }
    });

    let mut harness = Harness::attach(&socket).expect("the control socket accepts");
    assert!(
        harness.until(|model| matches!(
            &model.changes,
            Changes::NotFollowing { cause, ended: false }
                if matches!(
                    cause.as_ref(),
                    ClientError::SubscribeRefused(ControlError {
                        code: ErrorCode::UnknownOperation,
                        ..
                    })
                )
        )),
        "expected NotFollowing for unknown-operation: {:?}",
        harness.model.changes
    );
    assert!(
        harness.until(|model| model.server.ready().is_some()),
        "initial overview never loaded"
    );
    let before = *requests
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    press(&mut harness, KeyCode::Char('r'));
    assert!(
        harness.until(|_| {
            *requests
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                > before
        }),
        "manual refresh did not re-read server-info"
    );
    harness.stop();
    server.join().expect("fake server exits");
}

#[test]
fn unrequested_bytes_on_change_stream_mark_not_following_and_r_restarts_it() {
    let directory = TempDir::new("unrequested-stream");
    let socket = directory.join("control.sock");
    let listener = UnixListener::bind(&socket).expect("a bindable socket path");
    let server = std::thread::spawn(move || {
        let mut threads = Vec::new();
        for (index, incoming) in listener.incoming().take(4).enumerate() {
            let Ok(mut stream) = incoming else {
                break;
            };
            threads.push(std::thread::spawn(move || {
                if index == 2 {
                    if stream.write_all(b"unexpected-idle-line\n").is_err() {
                        return;
                    }
                    let mut reader = BufReader::new(stream);
                    let mut discard = String::new();
                    assert!(reader.read_line(&mut discard).is_ok());
                    return;
                }
                let reader = BufReader::new(stream.try_clone().expect("clone"));
                for line in reader.lines() {
                    let Ok(line) = line else {
                        return;
                    };
                    if line.contains("\"op\":\"subscribe\"") {
                        if stream
                            .write_all(b"{\"status\":\"ok\",\"result\":{\"notice\":\"subscribed\"}}\n")
                            .is_err()
                        {
                            return;
                        }
                        if index == 1 {
                            if stream
                                .write_all(
                                    b"{\"status\":\"ok\",\"result\":{\"notice\":\"subscribed\"}}\n",
                                )
                                .is_err()
                            {
                                return;
                            }
                            return;
                        }
                    } else if line.contains("\"op\":\"server-info\"") {
                        if stream
                            .write_all(
                                b"{\"status\":\"ok\",\"result\":{\"reply\":\"server-info\",\"version\":\"0.1.0\",\"state_file\":\"/tmp/state.toml\",\"control_socket\":\"/tmp/control.sock\",\"namespaces\":0,\"listeners\":[]}}\n",
                            )
                            .is_err()
                        {
                            return;
                        }
                    } else if stream
                        .write_all(
                            b"{\"status\":\"ok\",\"result\":{\"reply\":\"session-list\",\"sessions\":[]}}\n",
                        )
                        .is_err()
                    {
                        return;
                    }
                }
            }));
        }
        for thread in threads {
            thread.join().expect("handler joins");
        }
    });

    let mut harness = Harness::attach(&socket).expect("the control socket accepts");
    assert!(
        harness.until(|model| matches!(model.changes, Changes::NotFollowing { ended: true, .. })),
        "expected ended NotFollowing: {:?}",
        harness.model.changes
    );
    press(&mut harness, KeyCode::Char('r'));
    assert!(
        harness.until(|model| matches!(model.changes, Changes::Following)),
        "r did not restart change following: {:?}",
        harness.model.changes
    );
    harness.stop();
    server.join().expect("fake server exits");
}

#[test]
fn the_fixture_serves_what_the_tests_assume() {
    assert!(STATE.contains("transport = \"tcp\""));
    assert!(STATE.contains("transport = \"unix\""));
    assert!(STATE.contains("name = \"project\""));
}
