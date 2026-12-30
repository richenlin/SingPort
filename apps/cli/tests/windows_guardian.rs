#![cfg(windows)]

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
#[ignore = "subprocess fixture for the Windows guardian"]
fn fixture_core() {
    let _connection = TcpStream::connect(std::env::var("SINGPORT_TEST_LISTENER").unwrap()).unwrap();
    // Bound the fixture's lifetime even if an old guardian leaves it orphaned.
    std::thread::sleep(Duration::from_secs(15));
}

fn exercise_guardian(force: bool) {
    let dir = tempfile::tempdir().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut guardian = Command::new(env!("CARGO_BIN_EXE_singport"))
        .arg("--internal-core-guardian")
        .arg(dir.path().join("absent-journal"))
        .arg(std::env::current_exe().unwrap())
        .args(["--ignored", "--exact", "fixture_core"])
        .env(
            "SINGPORT_TEST_LISTENER",
            listener.local_addr().unwrap().to_string(),
        )
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(
                    guardian.try_wait().unwrap().is_none(),
                    "guardian exited early"
                );
                assert!(Instant::now() < deadline, "core did not start");
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("{e}"),
        }
    };
    // Winsock accepts inherit the listener's nonblocking mode.
    socket.set_nonblocking(false).unwrap();
    if force {
        // Keep the lease open: there is no opportunity for Rust cleanup.
        guardian.kill().unwrap();
    } else {
        drop(guardian.stdin.take());
    }
    socket
        .set_read_timeout(Some(Duration::from_secs(4)))
        .unwrap();
    match socket.read(&mut [0]) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("core connection survived guardian shutdown: {result:?}"),
    }
    let deadline = Instant::now() + Duration::from_secs(4);
    while guardian.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "guardian did not exit");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn closing_lease_stops_windows_core() {
    exercise_guardian(false);
}

#[test]
fn killing_guardian_stops_windows_core() {
    exercise_guardian(true);
}
