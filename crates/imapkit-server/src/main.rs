//! `imapkit-server <settings-file> [--stop-on-stdin-eof]`: serve the mail of the delivery store to its users.

use std::io::{Read, Write};
use std::process::ExitCode;
use std::sync::Arc;

use imapkit_server::{Host, MAX_SETTINGS, Settings};
use mxkit_host::{DirMailStore, Limits, UsersFile};

const USAGE: &str = "usage: imapkit-server <settings-file> [--stop-on-stdin-eof]";

fn read_settings(path: &std::ffi::OsStr) -> Result<Settings, String> {
    let mut text = String::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_SETTINGS + 1).read_to_string(&mut text))
        .map_err(|e| format!("cannot read the settings: {e}"))?;
    Settings::parse(&text).map_err(|e| e.to_string())
}

fn run() -> Result<(), String> {
    let mut path = None;
    let mut stop_on_eof = false;
    for argument in std::env::args_os().skip(1) {
        if argument == "--stop-on-stdin-eof" {
            stop_on_eof = true;
        } else if path.is_none() {
            path = Some(argument);
        } else {
            return Err(USAGE.into());
        }
    }
    let settings = read_settings(&path.ok_or(USAGE)?)?;
    let users = UsersFile::open(&settings.users).map_err(|e| e.to_string())?;
    let limits = Limits {
        max_messages: settings.max_messages,
        ..Limits::default()
    };
    let store = DirMailStore::with_limits(&settings.store, &settings.state, limits)
        .map_err(|e| format!("cannot open the mail store: {e}"))?;
    let host = Host::bind(settings, Arc::new(users), Arc::new(store)).map_err(|e| e.to_string())?;
    let mut out = std::io::stdout();
    for (address, implicit_tls) in host.local_addrs().map_err(|e| e.to_string())? {
        let kind = if implicit_tls { "TLS" } else { "STARTTLS" };
        writeln!(out, "listening on {address} ({kind})").map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())?;
    if stop_on_eof {
        let stop = host.stop_handle();
        std::thread::spawn(move || {
            let mut sink = [0u8; 256];
            while matches!(std::io::stdin().read(&mut sink), Ok(n) if n > 0) {}
            stop.stop();
        });
    }
    host.run();
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // A closed standard error is no reason to panic on the way out.
            let _ = writeln!(std::io::stderr(), "{message}");
            ExitCode::FAILURE
        }
    }
}
