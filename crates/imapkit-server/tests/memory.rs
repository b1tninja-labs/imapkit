//! One `FETCH` and the memory it holds. This test is alone in its binary: what it measures is the high-water mark of
//! the whole process, and another test running beside it (a server of its own, a message of its own) would raise
//! that mark and make it fail or, worse, hide a regression behind the other's allocations.

mod common;

use std::fs;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use common::{ALICE, PASSWORD, Peer, Running, Scratch, Wire, mail};

/// The octets a command may have used, as the operating system counts the high-water mark of this process, or `None`
/// where this test cannot ask. There is no counting allocator here: the workspace forbids `unsafe`.
fn peak_memory() -> Option<u64> {
    if cfg!(target_os = "linux") {
        let status = fs::read_to_string("/proc/self/status").ok()?;
        let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
        let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
        return Some(kib * 1024);
    }
    if cfg!(windows) {
        let command = format!("(Get-Process -Id {}).PeakWorkingSet64", std::process::id());
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &command])
            .output()
            .ok()?;
        return String::from_utf8_lossy(&out.stdout).trim().parse().ok();
    }
    None
}

/// Send `command` on a signed-in clear connection and read the answer without keeping it, up to the tagged line.
/// The octets and the tagged line are returned.
fn discard_answer(peer: &mut Peer, command: &str) -> (u64, String) {
    peer.count += 1;
    let tag = format!("m{}", peer.count);
    peer.write(format!("{tag} {command}\r\n").as_bytes());
    let Wire::Clear(stream) = &mut peer.wire else {
        panic!("clear text expected");
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let marker = format!("\r\n{tag} ").into_bytes();
    let (mut total, mut tail) = (0_u64, Vec::new());
    let mut chunk = vec![0u8; 1 << 16];
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        assert!(Instant::now() < deadline, "no answer");
        let n = match stream.read(&mut chunk) {
            Ok(0) => panic!("the server closed"),
            Ok(n) => n,
            Err(_) => continue,
        };
        total += n as u64;
        tail.extend_from_slice(&chunk[..n]);
        if let Some(at) = tail
            .windows(marker.len())
            .position(|w| w == marker.as_slice())
        {
            let rest = &tail[at + 2..];
            if let Some(end) = rest.windows(2).position(|w| w == b"\r\n") {
                return (total, String::from_utf8_lossy(&rest[..end]).into_owned());
            }
        }
        // Only what could hold the marker or the line after it is kept.
        if tail.len() > 4096 {
            tail.drain(..tail.len() - 4096);
        }
    }
}

/// One `FETCH` that names an 8 MiB message 64 times used to make the server hold about 190 times the message. What a
/// command holds is bounded by `max-message` now, whatever the client names.
#[test]
fn one_fetch_holds_a_bounded_amount_of_memory_whatever_it_names() {
    const MESSAGE: usize = 8 << 20;
    const MAX: u64 = 10 << 20;
    let scratch = Scratch::new();
    // Written in pieces, so that this process does not hold the message itself: its peak is what is measured.
    fs::create_dir_all(scratch.mailbox()).unwrap();
    let mut file = fs::File::create(scratch.mailbox().join("000000001000.000000000.7.0")).unwrap();
    file.write_all(&mail("big", "")[..mail("big", "").len() - 2])
        .unwrap();
    let piece = vec![b'x'; 1 << 20];
    for _ in 0..MESSAGE >> 20 {
        file.write_all(&piece).unwrap();
    }
    file.write_all(b"\r\n").unwrap();
    drop((file, piece));
    let server = Running::start(
        &scratch,
        &format!("allow-cleartext-auth on\nmax-message {MAX}\n"),
    );
    let mut peer = server.clear();
    peer.greeting();
    peer.ok(&format!("LOGIN {ALICE} {PASSWORD}"));
    peer.ok("SELECT INBOX");
    // The first command has paid for what the server sets up once: threads, buffers, the state of the account.
    let (_, warm) = discard_answer(&mut peer, "FETCH 1 (UID FLAGS)");
    assert!(warm.contains(" OK"), "{warm}");
    let Some(before) = peak_memory() else {
        eprintln!("no way to read the peak memory here");
        return;
    };
    let items = vec!["BODY.PEEK[]"; 64].join(" ");
    let (octets, last) = discard_answer(&mut peer, &format!("FETCH 1 ({items})"));
    let after = peak_memory().unwrap();
    let grew = after.saturating_sub(before);
    eprintln!("the command raised the peak by {} MiB", grew >> 20);
    // The message as read, the section as copied for the answer, and the answer as encoded: three copies, not 190.
    assert!(
        grew < 3 * MESSAGE as u64 + (4 << 20),
        "the command raised the peak by {} MiB",
        grew >> 20
    );
    // One copy is sent, `NIL` for the rest, and the command says that it did not answer all.
    assert!(last.contains("NO [LIMIT]"), "{last}");
    assert!(octets < 2 * MESSAGE as u64, "{octets}");
}
