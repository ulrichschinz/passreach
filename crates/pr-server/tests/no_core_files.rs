// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Whatever runs passreachd in deploy/ switches core files off: they would
//! hold the server's keys (ADR 0831).

#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::Path;

fn read(path: &str) -> String {
    let deploy = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy");
    std::fs::read_to_string(deploy.join(path)).unwrap()
}

#[test]
fn systemd_units() {
    for unit in ["passreachd.service", "passreachd-backup.service"] {
        let text = read(&format!("systemd/{unit}"));
        assert!(text.lines().any(|l| l == "LimitCORE=0"), "{unit}");
    }
}

#[test]
fn compose_services() {
    let text = read("docker/compose.yaml");
    let services = text
        .split("    image: passreach/passreachd:local\n")
        .skip(1);
    // Up to the next service, which begins with two spaces and a name.
    let bodies: Vec<_> = services.map(|s| s.split("\n\n").next().unwrap()).collect();
    assert_eq!(bodies.len(), 2);
    for body in bodies {
        assert!(body.contains("    ulimits:\n      core: 0\n"), "{body}");
    }
}
