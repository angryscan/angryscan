use std::process::Command;

mod cli_integration;
mod connection_secret_cli;
mod eval_text_cli;
mod pack_cli;
mod plugin_and_scan_export_cli;
mod registry_and_profile_cli;
mod ux_signals_exit_codes;

pub(crate) fn angryscan_cmd() -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_angryscan"));
    cmd.env("DBUS_SESSION_BUS_ADDRESS", "");
    cmd
}

#[test]
fn angryscan_cmd_isolates_dbus_session_bus_address() {
    let mut cmd = angryscan_cmd();
    cmd.env("ADS_PASSPHRASE", "test-passphrase");
    cmd.env("ADS_WORKSPACE", "/tmp/test-ws");

    let dbus = cmd
        .get_envs()
        .find(|(k, _)| *k == std::ffi::OsStr::new("DBUS_SESSION_BUS_ADDRESS"))
        .map(|(_, v)| v);
    assert_eq!(
        dbus,
        Some(Some(std::ffi::OsStr::new(""))),
        "angryscan_cmd() must explicitly set DBUS_SESSION_BUS_ADDRESS to empty string"
    );

    let passphrase = cmd
        .get_envs()
        .find(|(k, _)| *k == std::ffi::OsStr::new("ADS_PASSPHRASE"))
        .map(|(_, v)| v);
    assert_eq!(
        passphrase,
        Some(Some(std::ffi::OsStr::new("test-passphrase"))),
        "caller-supplied ADS_PASSPHRASE must be preserved"
    );

    let workspace = cmd
        .get_envs()
        .find(|(k, _)| *k == std::ffi::OsStr::new("ADS_WORKSPACE"))
        .map(|(_, v)| v);
    assert_eq!(
        workspace,
        Some(Some(std::ffi::OsStr::new("/tmp/test-ws"))),
        "caller-supplied ADS_WORKSPACE must be preserved"
    );
}
