//! Properties that only exist across pieces: insertion-order independence over
//! whole tables and alias directories.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};

use super::mode::{EffectiveMode, ShareMode};
use super::name::Name;
use super::resolve::DirContext;
use super::table::{RuleSpec, RuleTable, TableError};
use super::test_support::{describe, dir, listing, name, path, table};

fn worked_example() -> RuleTable {
    table([
        RuleSpec::new("/path/to/project", ShareMode::Rw).with_target("/path/to/project"),
        RuleSpec::new("/path/to/project/*", ShareMode::Hidden),
        RuleSpec::new("/path/to/project/foo", ShareMode::Rw),
        RuleSpec::new("/path/to/project/bar", ShareMode::Ro),
        RuleSpec::new("/path/to/project/file.txt", ShareMode::Rw),
    ])
}

fn host_listing() -> [Name; 4] {
    [name("foo"), name("bar"), name("secret"), name("file.txt")]
}

#[test]
fn the_worked_example_resolves_as_documented() {
    let table = worked_example();
    let project = dir(&table, "/path/to/project");

    assert_eq!(
        describe(&table.resolve(&project, &name("foo"))),
        "Rw graft=\"/path/to/project\" relative=\"foo\""
    );
    assert_eq!(
        describe(&table.resolve(&project, &name("bar"))),
        "Ro graft=\"/path/to/project\" relative=\"bar\""
    );
    assert_eq!(
        describe(&table.resolve(&project, &name("file.txt"))),
        "Rw graft=\"/path/to/project\" relative=\"file.txt\""
    );
    assert_eq!(
        describe(&table.resolve(&project, &name("secret"))),
        "Nonexistent"
    );
    assert_eq!(
        describe(&table.resolve(&project, &name("anything-else"))),
        "Nonexistent"
    );
}

#[test]
fn the_worked_example_lists_as_documented() {
    let table = worked_example();
    let project = dir(&table, "/path/to/project");
    assert_eq!(
        listing(&table.enumerate(&project, host_listing())),
        // Every name the host has is a literal child or hidden, so the
        // listing is the literal children, in the order of their ids and not
        // the order the host listing came in.
        [
            r#"bar Ro graft="/path/to/project" relative="bar""#.to_owned(),
            r#"file.txt Rw graft="/path/to/project" relative="file.txt""#.to_owned(),
            r#"foo Rw graft="/path/to/project" relative="foo""#.to_owned(),
        ]
    );
}

#[test]
fn the_worked_example_hides_secret_from_every_direction() {
    let table = worked_example();
    assert_eq!(table.walk(&path("/path/to/project/secret")), None);
    assert_eq!(table.walk(&path("/path/to/project/secret/inner")), None);
    // The host-backed enumerator filters it from the supplied listing. Passing
    // no host names exercises the same state-dispatched entry point and still
    // cannot surface the hidden literal.
    let project = dir(&table, "/path/to/project");
    for listed in [
        table.enumerate(&project, host_listing()),
        table.enumerate(&project, []),
    ] {
        assert!(listed.iter().all(|entry| entry.name != name("secret")));
    }
}

#[test]
fn the_worked_example_resolves_whole_paths_as_a_lookup_would() {
    let table = worked_example();
    let resolve = |raw: &str| describe(&table.resolve_path(&path(raw)));

    assert_eq!(resolve("/"), "SynthesizedDir");
    assert_eq!(resolve("/path/to"), "SynthesizedDir");
    assert_eq!(
        resolve("/path/to/project"),
        "Rw graft=\"/path/to/project\" relative=\"\""
    );
    assert_eq!(
        resolve("/path/to/project/bar"),
        "Ro graft=\"/path/to/project\" relative=\"bar\""
    );
    assert_eq!(
        resolve("/path/to/project/bar/deeper"),
        "Ro graft=\"/path/to/project\" relative=\"bar/deeper\""
    );
    assert_eq!(resolve("/path/to/project/secret"), "Nonexistent");
    assert_eq!(resolve("/path/to/project/secret/inner"), "Nonexistent");
    assert_eq!(resolve("/elsewhere"), "Nonexistent");
}

#[test]
fn mounting_the_example_subpath_walks_synthesized_directories() {
    let table = worked_example();
    assert!(dir(&table, "/path").backing().is_none());
    assert!(dir(&table, "/path/to").backing().is_none());
    assert_eq!(
        dir(&table, "/path/to/project").mode(),
        Some(EffectiveMode::Rw)
    );

    assert_eq!(
        listing(&table.enumerate(&DirContext::root(), [])),
        ["path SynthesizedDir".to_owned()]
    );
    assert_eq!(
        listing(&table.enumerate(&dir(&table, "/path"), [])),
        ["to SynthesizedDir".to_owned()]
    );
    assert_eq!(
        listing(&table.enumerate(&dir(&table, "/path/to"), [])),
        [r#"project Rw graft="/path/to/project" relative="""#.to_owned()]
    );
}

#[test]
fn aliased_grafts_resolve_independently_per_namespace_path() {
    let table = table([
        RuleSpec::new("/rw-view", ShareMode::Rw).with_target("/srv/shared"),
        RuleSpec::new("/ro-view", ShareMode::Ro).with_target("/srv/shared"),
        RuleSpec::new("/ro-view/secret", ShareMode::Hidden),
        RuleSpec::new("/rw-view/notes", ShareMode::Ro),
    ]);
    let (writable, readable) = (dir(&table, "/rw-view"), dir(&table, "/ro-view"));

    assert_eq!(
        describe(&table.resolve(&writable, &name("data"))),
        "Rw graft=\"/srv/shared\" relative=\"data\""
    );
    assert_eq!(
        describe(&table.resolve(&readable, &name("data"))),
        "Ro graft=\"/srv/shared\" relative=\"data\""
    );

    assert_eq!(
        describe(&table.resolve(&writable, &name("secret"))),
        "Rw graft=\"/srv/shared\" relative=\"secret\""
    );
    assert_eq!(
        describe(&table.resolve(&readable, &name("secret"))),
        "Nonexistent"
    );
    assert_eq!(
        describe(&table.resolve(&writable, &name("notes"))),
        "Ro graft=\"/srv/shared\" relative=\"notes\""
    );
    assert_eq!(
        describe(&table.resolve(&readable, &name("notes"))),
        "Ro graft=\"/srv/shared\" relative=\"notes\""
    );

    let names = [name("data"), name("secret"), name("notes")];
    assert_eq!(
        listing(&table.enumerate(&writable, names.clone())),
        [
            r#"data Rw graft="/srv/shared" relative="data""#.to_owned(),
            r#"secret Rw graft="/srv/shared" relative="secret""#.to_owned(),
            r#"notes Ro graft="/srv/shared" relative="notes""#.to_owned(),
        ]
    );
    assert_eq!(
        listing(&table.enumerate(&readable, names)),
        [
            r#"data Ro graft="/srv/shared" relative="data""#.to_owned(),
            r#"notes Ro graft="/srv/shared" relative="notes""#.to_owned(),
        ]
    );
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![Vec::new()];
    }
    let mut permuted = Vec::new();
    for (index, item) in items.iter().enumerate() {
        let mut rest = items.to_vec();
        drop(rest.remove(index));
        for mut tail in permutations(&rest) {
            tail.insert(0, item.clone());
            permuted.push(tail);
        }
    }
    permuted
}

fn probe_rules() -> Vec<RuleSpec> {
    vec![
        RuleSpec::new("/project", ShareMode::Rw).with_target("/srv/project"),
        RuleSpec::new("/project/*", ShareMode::Hidden),
        RuleSpec::new("/project", ShareMode::Ro).with_match("keep-*"),
        RuleSpec::new("/project/notes.txt", ShareMode::Ro),
        RuleSpec::new("/project/src", ShareMode::Rw),
        RuleSpec::new("/other/deep", ShareMode::Ro).with_target("/srv/other"),
        RuleSpec::new("/nope", ShareMode::Hidden),
    ]
}

fn decisions(table: &RuleTable) -> Vec<String> {
    let directories = ["/", "/project", "/project/src", "/other", "/other/deep"];
    let names = [
        "project",
        "notes.txt",
        "src",
        "other",
        "deep",
        "nope",
        "stranger",
        "keep-one",
        ".keep-one",
    ];
    let mut rendered = Vec::new();
    for raw in directories {
        let namespace_path = path(raw);
        let Some(directory) = table.walk(&namespace_path) else {
            rendered.push(format!("{raw} unreachable"));
            continue;
        };
        rendered.push(format!(
            "{raw} host_backed={}",
            directory.backing().is_some()
        ));
        for entry in names {
            let resolution = table.resolve(&directory, &name(entry));
            rendered.push(format!("{raw} {entry} -> {}", describe(&resolution)));
        }
        rendered.push(format!(
            "{raw} synthesized {:?}",
            listing(&table.enumerate(&directory, []))
        ));
        let host_names: Vec<Name> = names.iter().copied().map(name).collect();
        rendered.push(format!(
            "{raw} host {:?}",
            listing(&table.enumerate(&directory, host_names))
        ));
    }
    rendered
}

#[test]
fn insertion_order_never_changes_a_decision() {
    let reference = table(probe_rules());
    let expected = decisions(&reference);
    let orderings = permutations(&probe_rules());
    assert_eq!(
        orderings.len(),
        5040,
        "every ordering of the seven rules is exercised"
    );
    for ordering in orderings {
        let permuted = table(ordering.clone());
        // The built table itself is order-independent, so every decision that
        // reads it is too. This asserts it directly as well.
        assert_eq!(
            permuted, reference,
            "table differs for ordering {ordering:?}"
        );
        assert_eq!(
            decisions(&permuted),
            expected,
            "decisions differ for ordering {ordering:?}"
        );
    }
}

#[test]
fn insertion_order_never_changes_which_defect_is_reported() {
    let rules = vec![
        RuleSpec::new("/a", ShareMode::Rw).with_target("/srv/a"),
        RuleSpec::new("/a/secret", ShareMode::Hidden),
        // Unreachable: it sits under a hidden rule.
        RuleSpec::new("/a/secret/key", ShareMode::Ro),
        // Targetless: no enclosing graft supplies a backing.
        RuleSpec::new("/b/c", ShareMode::Ro),
    ];
    let expected = RuleTable::build(rules.clone()).expect_err("two defects");
    assert!(matches!(expected, TableError::Unreachable { .. }));
    for ordering in permutations(&rules) {
        let error = RuleTable::build(ordering.clone()).expect_err("two defects");
        assert_eq!(error, expected, "error differs for ordering {ordering:?}");
    }
}
