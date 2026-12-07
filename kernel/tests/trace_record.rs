// SPDX-License-Identifier: GPL-2.0

#[path = "vfs_trace_record.rs"]
mod trace_record;

use std::collections::BTreeMap;
use trace_record::{RecordError, TraceRecord, find_task_named_in, records};

/// A wakeup record as the kernel prints it, after the name `name` and the
/// pid `task`.
fn wakeup(name: &str, task: i32) -> String {
    format!(
        "{name:>16}-{task:<7} [001] d..2.  595.301234: sched_waking: comm=transport-test pid=14018 prio=120 target_cpu=001"
    )
}

fn parsed(line: &str) -> TraceRecord {
    TraceRecord::parse(line).unwrap()
}

#[test]
fn a_record_whose_name_is_not_cached_yet_shows_its_task() {
    assert_eq!(parsed(&wakeup("<...>", 14026)).task, 14026);
}

#[test]
fn a_dash_inside_the_name_is_part_of_the_name() {
    assert_eq!(parsed(&wakeup("voidport-conn", 14026)).task, 14026);
}

#[test]
fn a_task_of_seven_digits_fills_its_column() {
    let line = wakeup("voidport-conn", 4_194_303);
    assert!(line.contains("-4194303 ["));
    assert_eq!(parsed(&line).task, 4_194_303);
}

#[test]
fn a_line_without_a_processor_fails_with_the_line() {
    let error = TraceRecord::parse("voidport-conn-14026").unwrap_err();
    assert_eq!(
        error.to_string(),
        "the record does not show its processor: voidport-conn-14026"
    );
}

#[test]
fn a_head_without_a_dash_fails_with_the_line() {
    let error = TraceRecord::parse("14026 [001] d..2.").unwrap_err();
    assert_eq!(
        error.to_string(),
        "the record does not show its task: 14026 [001] d..2."
    );
}

#[test]
fn the_event_follows_the_time_of_the_record() -> Result<(), RecordError> {
    let line = wakeup("voidport-conn", 14026);
    assert_eq!(TraceRecord::parse(&line)?.event()?, "sched_waking");
    Ok(())
}

#[test]
fn a_colon_inside_the_name_is_no_event() -> Result<(), RecordError> {
    let line = wakeup("a: b", 14026);
    assert_eq!(TraceRecord::parse(&line)?.event()?, "sched_waking");
    Ok(())
}

#[test]
fn a_record_without_an_event_fails_with_the_line() -> Result<(), RecordError> {
    let line = "voidport-conn-14026 [001] d..2.";
    let event = TraceRecord::parse(line)?.event().map(str::to_owned);
    assert_eq!(
        event.map_err(|error| error.to_string()),
        Err(format!("the record does not show its event: {line}"))
    );
    Ok(())
}

#[test]
fn a_field_reads_up_to_its_end_or_its_closing_quote() {
    let record = parsed(&format!("{} task=\"a b\" pid=7", wakeup("<...>", 3)));
    assert_eq!(record.field("comm").unwrap(), "transport-test");
    assert_eq!(record.field("task").unwrap(), "a b");
    assert!(record.field("state").is_err());
}

#[test]
fn the_header_of_the_trace_is_no_record() {
    let line = wakeup("<...>", 14026);
    let trace = format!("# tracer: nop\n#\n#           TASK-PID     CPU#\n{line}\n");
    let records = records(&trace).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].line(), line);
}

#[test]
fn lost_events_fail_with_the_trace() {
    let trace = format!(
        "{}\nCPU:1 [LOST 5 EVENTS]\n",
        wakeup("voidport-conn", 14026)
    );
    let message = records(&trace).unwrap_err().to_string();
    assert!(message.starts_with("the record does not show its task: CPU:1 [LOST 5 EVENTS]"));
    assert!(message.ends_with(&trace));
}

/// Finds the task named `voidport-conn` among `wakers`, the tasks that woke
/// a task, each with its name in /proc.
fn find_connection_task(wakers: &[(i32, Option<&str>)]) -> Result<i32, String> {
    let names: BTreeMap<_, _> = wakers.iter().copied().collect();
    let records = wakers
        .iter()
        .map(|&(task, _)| parsed(&wakeup("<...>", task)))
        .collect();
    find_task_named_in(records, "voidport-conn", |task| {
        Ok(names[&task].map(str::to_owned))
    })
    .map_err(|error| error.to_string())
}

#[test]
fn the_one_task_of_the_name_is_found_by_its_pid() {
    let wakers = [(14026, Some("voidport-conn")), (31, Some("ksoftirqd/1"))];
    assert_eq!(find_connection_task(&wakers), Ok(14026));
}

#[test]
fn a_trace_without_the_name_fails_with_each_task_and_record() {
    let wakers = [(14026, None), (31, Some("ksoftirqd/1"))];
    assert_eq!(
        find_connection_task(&wakers),
        Err(format!(
            "the trace does not contain a task named voidport-conn:\n\
             the task 31 is named ksoftirqd/1\n\
             the task 14026 has exited\n{}\n{}",
            wakeup("<...>", 14026),
            wakeup("<...>", 31)
        ))
    );
}

#[test]
fn several_tasks_of_the_name_fail_with_the_trace() {
    let wakers = [
        (14026, Some("voidport-conn")),
        (14030, Some("voidport-conn")),
    ];
    let message = find_connection_task(&wakers).unwrap_err();
    assert!(message.starts_with("the trace contains several tasks named voidport-conn:"));
    assert!(message.ends_with(&wakeup("<...>", 14030)));
}
