use std::collections::BTreeSet;

const COMMANDS_SOURCE: &str = include_str!("../../build.rs");
const MAIN_SOURCE: &str = include_str!("../main.rs");
const MAIN_CAPABILITY: &str = include_str!("../../capabilities/main.json");
const QUICK_CAPABILITY: &str = include_str!("../../capabilities/quick.json");
const MAIN_SCRIPTS: &[&str] = &[
    include_str!("../../../ui/js/main.js"),
    include_str!("../../../ui/js/rows.js"),
    include_str!("../../../ui/js/services.js"),
    include_str!("../../../ui/js/forms.js"),
    include_str!("../../../ui/js/ipc.js"),
];
const QUICK_SCRIPTS: &[&str] = &[
    include_str!("../../../ui/js/quick.js"),
    include_str!("../../../ui/js/rows.js"),
    include_str!("../../../ui/js/services.js"),
    include_str!("../../../ui/js/ipc.js"),
];

fn invoked_commands(scripts: &[&str]) -> BTreeSet<String> {
    let marker = "invoke(\"";
    let mut names = BTreeSet::new();
    for script in scripts {
        let mut rest = *script;
        while let Some(at) = rest.find(marker) {
            rest = &rest[at + marker.len()..];
            let end = rest.find('"').unwrap();
            names.insert(rest[..end].to_owned());
        }
    }
    names
}

fn manifest_commands() -> BTreeSet<String> {
    let start = COMMANDS_SOURCE.find("COMMANDS: &[&str] = &[").unwrap();
    let body = &COMMANDS_SOURCE[start..];
    let body = &body[..body.find("];").unwrap()];
    body.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

fn registered_handlers() -> BTreeSet<String> {
    let start = MAIN_SOURCE.find("tauri::generate_handler![").unwrap();
    let body = &MAIN_SOURCE[start..];
    let body = &body[..body.find("]").unwrap()];
    body.lines()
        .filter_map(|line| {
            line.trim()
                .trim_end_matches(',')
                .strip_prefix("shell::ipc::")
                .map(str::to_owned)
        })
        .collect()
}

fn granted_commands(capability: &str) -> BTreeSet<String> {
    capability
        .split('"')
        .filter_map(|token| token.strip_prefix("allow-"))
        .map(|name| name.replace('-', "_"))
        .collect()
}

#[test]
fn every_command_the_main_window_invokes_is_registered_and_permitted() {
    let invoked = invoked_commands(MAIN_SCRIPTS);
    assert!(invoked.contains("status"));
    assert!(invoked.contains("reset_unsupported_vault"));
    let manifest = manifest_commands();
    let handlers = registered_handlers();
    let granted = granted_commands(MAIN_CAPABILITY);
    let missing_from_manifest: Vec<_> = invoked.difference(&manifest).collect();
    let missing_from_handlers: Vec<_> = invoked.difference(&handlers).collect();
    let missing_from_capability: Vec<_> = invoked.difference(&granted).collect();
    assert!(
        missing_from_manifest.is_empty(),
        "{missing_from_manifest:?}"
    );
    assert!(
        missing_from_handlers.is_empty(),
        "{missing_from_handlers:?}"
    );
    assert!(
        missing_from_capability.is_empty(),
        "{missing_from_capability:?}"
    );
}

#[test]
fn every_command_the_quick_window_invokes_is_registered_and_permitted() {
    let invoked = invoked_commands(QUICK_SCRIPTS);
    assert!(invoked.contains("status"));
    let manifest = manifest_commands();
    let handlers = registered_handlers();
    let granted = granted_commands(QUICK_CAPABILITY);
    let missing_from_manifest: Vec<_> = invoked.difference(&manifest).collect();
    let missing_from_handlers: Vec<_> = invoked.difference(&handlers).collect();
    let missing_from_capability: Vec<_> = invoked.difference(&granted).collect();
    assert!(
        missing_from_manifest.is_empty(),
        "{missing_from_manifest:?}"
    );
    assert!(
        missing_from_handlers.is_empty(),
        "{missing_from_handlers:?}"
    );
    assert!(
        missing_from_capability.is_empty(),
        "{missing_from_capability:?}"
    );
}
