//! End-to-end protocol test: a full `serve` ↔ `connect` session over the
//! in-memory signaling mock, with `iroh` running on loopback (direct path,
//! no relay), a fake echo "sshd" as the local target, and a scripted fake
//! `ssh` client standing in for the real one.
//!
//! This exercises everything except the public Nostr relays: SPAKE2 over the
//! signaling channel, HKDF key schedule, key confirmation MACs, encrypted
//! `EndpointAddr` envelopes, iroh dial/accept, stream-binding token, the
//! `--local-port` ingress, ssh spawn, and the QUIC↔TCP bridge in both
//! directions.

use pake_ssh::backend::BackendMode;
use pake_ssh::code::PakeCode;
use pake_ssh::error::AppError;
use pake_ssh::session::{connect, serve, ConnectOpts, ServeOpts, StrictHostKey};
use pake_ssh::signaling::mock::MockNetwork;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const PAYLOAD: &[u8] = b"ping-through-pake-ssh";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_session_over_mock_signaling() {
    // Silence human-readable status chatter on stderr.
    // (tests capture it via cargo; the lines below keep output tidy)
    let code = PakeCode::parse("7777-acorn-panda-falcon").unwrap();

    // --- fake local "sshd": echo server that records what it receives ---
    let sshd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sshd_addr = sshd.local_addr().unwrap();
    let received: Arc<tokio::sync::Mutex<Vec<u8>>> = Arc::default();
    let got_payload = Arc::new(AtomicBool::new(false));
    let echo_seen = got_payload.clone();
    let sshd_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = sshd.accept().await {
            let received = received.clone();
            let echo_seen = echo_seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            received.lock().await.extend_from_slice(&buf[..n]);
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            if &buf[..n] == PAYLOAD {
                                echo_seen.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
            });
        }
    });

    // --- pick a free port for the client ingress ---
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);

    // --- fake `ssh` client: connect to `-p PORT` and pipe a payload ---
    let script = std::env::temp_dir().join("pake-ssh-fake-ssh.sh");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/bash
set -eu
PORT=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-p" ]; then PORT="$a"; fi
  prev="$a"
done
exec 3<>/dev/tcp/127.0.0.1/"$PORT"
printf '%s' "{payload}" >&3
# read the echo back (best effort; the serve side asserts the exact bytes)
timeout 10 head -c {len} <&3 > /dev/null 2> /dev/null || true
exit 0
"#,
            payload = String::from_utf8_lossy(PAYLOAD),
            len = PAYLOAD.len()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    // --- run the two peers ---
    let net = MockNetwork::new();
    let serve_opts = ServeOpts {
        backend: BackendMode::System,
        target: sshd_addr,
        words: 3,
        pqc_only: false,
        ttl: Duration::from_secs(30),
        no_relay: true,
        iroh_relay: None,
        keep_alive: false,
        json: false,
        require_consent: false,
        fixed_code: Some(code.clone()),
        event_tx: None,
        consent_tx: None,
    };

    let connect_opts = ConnectOpts {
        code: code.to_string(),
        no_relay: true,
        iroh_relay: None,
        pqc_only: false,
        ssh_bin: script.to_string_lossy().into_owned(),
        local_port,
        strict_host_key: StrictHostKey::No,
        user: Some("testuser".into()),
        ssh_opts: Vec::new(),
        ssh_args: Vec::new(),
    };

    let serve_fut = serve(&serve_opts, &net.serve);
    let connect_fut = connect(&connect_opts, &net.connect);

    // Both peers must finish cleanly within the TTL.
    let (serve_res, connect_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(serve_fut, connect_fut)
    })
    .await
    .expect("session completed within 60s");
    connect_res.expect("connect failed");
    serve_res.expect("serve failed");

    // The payload traversed client → QUIC → serve bridge → "sshd".
    assert!(
        got_payload.load(Ordering::SeqCst),
        "fake sshd never saw the payload"
    );

    sshd_task.abort();
    let _ = std::fs::remove_file(&script);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn end_to_end_session_in_pqc_only_mode() {
    // Protocol v2: ML-KEM-768 + PSK handshake, PQ-pinned iroh TLS, and the
    // app-layer AEAD over QUIC — exercised end to end over loopback.
    let code = PakeCode::generate(pake_ssh::code::PQC_MIN_WORDS).unwrap();

    let sshd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sshd_addr = sshd.local_addr().unwrap();
    let got_payload = Arc::new(AtomicBool::new(false));
    let echo_seen = got_payload.clone();
    let sshd_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = sshd.accept().await {
            let echo_seen = echo_seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                            if &buf[..n] == PAYLOAD {
                                echo_seen.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                }
            });
        }
    });

    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_port = probe.local_addr().unwrap().port();
    drop(probe);

    // The fake ssh ignores the pinned `-o` options and only looks for `-p`.
    let script = std::env::temp_dir().join("pake-ssh-fake-ssh-pq.sh");
    std::fs::write(
        &script,
        format!(
            r#"#!/bin/bash
set -eu
if [ "${{1:-}}" = "-Q" ]; then
  case "$2" in
    kex) echo mlkem768x25519-sha256 ;;
    cipher) echo chacha20-poly1305@openssh.com ;;
    mac) echo hmac-sha2-256-etm@openssh.com ;;
  esac
  exit 0
fi
PORT=""
prev=""
for a in "$@"; do
  if [ "$prev" = "-p" ]; then PORT="$a"; fi
  prev="$a"
done
exec 3<>/dev/tcp/127.0.0.1/"$PORT"
printf '%s' "{payload}" >&3
timeout 10 head -c {len} <&3 > /dev/null 2> /dev/null || true
exit 0
"#,
            payload = String::from_utf8_lossy(PAYLOAD),
            len = PAYLOAD.len()
        ),
    )
    .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();

    let net = MockNetwork::new();
    let serve_opts = ServeOpts {
        backend: BackendMode::System,
        target: sshd_addr,
        words: pake_ssh::code::PQC_MIN_WORDS,
        pqc_only: true,
        ttl: Duration::from_secs(30),
        no_relay: true,
        iroh_relay: None,
        keep_alive: false,
        json: false,
        require_consent: false,
        fixed_code: Some(code.clone()),
        event_tx: None,
        consent_tx: None,
    };
    let connect_opts = ConnectOpts {
        code: code.to_string(),
        pqc_only: true,
        no_relay: true,
        iroh_relay: None,
        ssh_bin: script.to_string_lossy().into_owned(),
        local_port,
        strict_host_key: StrictHostKey::No,
        user: Some("testuser".into()),
        ssh_opts: Vec::new(),
        ssh_args: Vec::new(),
    };

    let serve_fut = serve(&serve_opts, &net.serve);
    let connect_fut = connect(&connect_opts, &net.connect);
    let (serve_res, connect_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(serve_fut, connect_fut)
    })
    .await
    .expect("pq session completed within 60s");
    connect_res.expect("pq connect failed");
    serve_res.expect("pq serve failed");
    assert!(
        got_payload.load(Ordering::SeqCst),
        "fake sshd never saw the pq payload"
    );

    sshd_task.abort();
    let _ = std::fs::remove_file(&script);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pqc_only_rejects_a_short_code_before_any_network_io() {
    let net = MockNetwork::new();
    let short = PakeCode::generate(3).unwrap();
    // Backend resolution happens before the code check; use a live target.
    let target = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap()
        .local_addr()
        .unwrap();
    let err = serve(
        &ServeOpts {
            backend: BackendMode::System,
            target,
            words: 3,
            pqc_only: true,
            ttl: Duration::from_secs(5),
            no_relay: true,
            iroh_relay: None,
            keep_alive: false,
            json: false,
            require_consent: false,
            fixed_code: Some(short.clone()),
            event_tx: None,
            consent_tx: None,
        },
        &net.serve,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 2);

    let err = connect(
        &ConnectOpts {
            code: short.to_string(),
            pqc_only: true,
            no_relay: true,
            iroh_relay: None,
            ssh_bin: "/bin/true".into(),
            local_port: 0,
            strict_host_key: StrictHostKey::No,
            user: None,
            ssh_opts: Vec::new(),
            ssh_args: Vec::new(),
        },
        &net.connect,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 2);

    // An `ssh` that cannot negotiate the pinned algorithms is refused before
    // any signaling traffic, so the host's one-time code is not consumed.
    let good = PakeCode::generate(pake_ssh::code::PQC_MIN_WORDS).unwrap();
    let err = connect(
        &ConnectOpts {
            code: good.to_string(),
            pqc_only: true,
            no_relay: true,
            iroh_relay: None,
            ssh_bin: "/nonexistent/pake-ssh-no-such-ssh".into(),
            local_port: 0,
            strict_host_key: StrictHostKey::No,
            user: None,
            ssh_opts: Vec::new(),
            ssh_args: Vec::new(),
        },
        &net.connect,
    )
    .await
    .unwrap_err();
    assert_eq!(err.exit_code(), 2);
    assert!(err.to_string().contains("cannot run"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_code_is_auth_failure_exit_4() {
    // A typo'd code must fail key confirmation with exit code 4 (spec §4.4)
    // instead of silently connecting.
    let sshd = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let sshd_addr = sshd.local_addr().unwrap();
    // accept-and-forget: never actually needed for the failed handshake
    tokio::spawn(async move {
        while let Ok((s, _)) = sshd.accept().await {
            drop(s);
        }
    });

    let code = PakeCode::parse("7777-acorn-panda-falcon").unwrap();
    let net = MockNetwork::new();
    let serve_opts = ServeOpts {
        backend: BackendMode::System,
        target: sshd_addr,
        words: 3,
        pqc_only: false,
        ttl: Duration::from_secs(20),
        no_relay: true,
        iroh_relay: None,
        keep_alive: false,
        json: false,
        require_consent: false,
        fixed_code: Some(code.clone()),
        event_tx: None,
        consent_tx: None,
    };

    // The helper types a wrong word (delta instead of charlie).
    let connect_opts = ConnectOpts {
        code: "7777-acorn-panda-velvet".into(),
        no_relay: true,
        iroh_relay: None,
        pqc_only: false,
        ssh_bin: "/bin/true".into(),
        local_port: 0,
        strict_host_key: StrictHostKey::No,
        user: None,
        ssh_opts: Vec::new(),
        ssh_args: Vec::new(),
    };

    let serve_fut = serve(&serve_opts, &net.serve);
    let connect_fut = connect(&connect_opts, &net.connect);
    let (serve_res, connect_res) = tokio::time::timeout(Duration::from_secs(60), async {
        tokio::join!(serve_fut, connect_fut)
    })
    .await
    .expect("handshake attempt finished");

    // The client learns nothing from a rejected handshake — PAKE secrecy
    // means it can only see the host never answering (exit 3 after trying
    // every candidate). The spec's wrong-code Exit 4 shows on the host:
    // the single-attempt MAC bailout.
    let err = connect_res.unwrap_err();
    assert_eq!(err.exit_code(), 3, "connect error: {err}");

    // serve hard-bails with exit 4 on the failed key confirmation.
    let serve_err = serve_res.unwrap_err();
    assert_eq!(serve_err.exit_code(), 4, "serve error: {serve_err}");
    assert!(
        matches!(serve_err, AppError::Auth(ref msg) if msg.contains("key confirmation")),
        "serve error: {serve_err}"
    );
}

// ---------------------------------------------------------------------------
// M2: built-in ephemeral russh SSH server (builtin backend)
// ---------------------------------------------------------------------------

/// A real OpenSSH client runs `bash -c 'printf ... > file'` on the builtin
/// in-memory russh server, through the full mock-signaled tunnel. This
/// exercises the entire SSH2 stack: transport kex against our ephemeral host
/// key, "none" auth acceptance, exec request, piped process spawn, stdout
/// pump, exit-status reporting and clean channel close.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtin_backend_real_ssh_exec() {
    let marker = std::env::temp_dir().join("pake-ssh-builtin-exec.txt");
    let _ = std::fs::remove_file(&marker);

    let code = PakeCode::parse("7777-acorn-panda-falcon").unwrap();
    let net = MockNetwork::new();
    let serve_opts = ServeOpts {
        backend: BackendMode::Builtin,
        target: "127.0.0.1:22".parse().unwrap(),
        words: 3,
        pqc_only: false,
        ttl: Duration::from_secs(60),
        no_relay: true,
        iroh_relay: None,
        keep_alive: false,
        json: false,
        require_consent: false,
        fixed_code: Some(code.clone()),
        event_tx: None,
        consent_tx: None,
    };
    let connect_opts = ConnectOpts {
        code: code.to_string(),
        no_relay: true,
        iroh_relay: None,
        pqc_only: false,
        // The real OpenSSH client, unmodified.
        ssh_bin: "ssh".into(),
        local_port: 0,
        strict_host_key: StrictHostKey::No,
        user: None,
        ssh_opts: Vec::new(),
        // NOTE: ssh flattens the remote command argv with spaces, so it
        // must survive remote re-parsing without extra quoting.
        ssh_args: vec![
            "printf".into(),
            format!("builtin-exec-ok > {}", marker.display()),
        ],
    };

    let serve_fut = serve(&serve_opts, &net.serve);
    let connect_fut = connect(&connect_opts, &net.connect);
    // Under `cargo test`, current_exe() is the test harness binary; point
    // the ssh ProxyCommand at the real pake-ssh CLI instead.
    std::env::set_var("PAKE_SSH_PROXY_BIN", env!("CARGO_BIN_EXE_pake-ssh"));

    let (serve_res, connect_res) = tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(serve_fut, connect_fut)
    })
    .await
    .expect("builtin exec session completed within 90s");

    connect_res.expect("connect (real ssh) failed");
    serve_res.expect("serve (builtin) failed");
    let content = std::fs::read_to_string(&marker).expect("marker file exists");
    assert_eq!(content, "builtin-exec-ok");
    let _ = std::fs::remove_file(&marker);
}

/// Same, but with a forced PTY (`ssh -tt`): covers pty_request, PTY process
/// spawn via portable-pty, and window-resize plumbing setup.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn builtin_backend_real_ssh_pty_exec() {
    let marker = std::env::temp_dir().join("pake-ssh-builtin-pty.txt");
    let _ = std::fs::remove_file(&marker);

    let code = PakeCode::parse("7777-acorn-panda-falcon").unwrap();
    let net = MockNetwork::new();
    let serve_opts = ServeOpts {
        backend: BackendMode::Builtin,
        target: "127.0.0.1:22".parse().unwrap(),
        words: 3,
        pqc_only: false,
        ttl: Duration::from_secs(60),
        no_relay: true,
        iroh_relay: None,
        keep_alive: false,
        json: false,
        require_consent: false,
        fixed_code: Some(code.clone()),
        event_tx: None,
        consent_tx: None,
    };
    let connect_opts = ConnectOpts {
        code: code.to_string(),
        no_relay: true,
        iroh_relay: None,
        pqc_only: false,
        ssh_bin: "ssh".into(),
        local_port: 0,
        strict_host_key: StrictHostKey::Yes,
        user: None,
        ssh_opts: vec!["-tt".into()],
        ssh_args: vec![
            "printf".into(),
            format!("builtin-pty-ok > {}", marker.display()),
        ],
    };

    let serve_fut = serve(&serve_opts, &net.serve);
    let connect_fut = connect(&connect_opts, &net.connect);
    // Under `cargo test`, current_exe() is the test harness binary; point
    // the ssh ProxyCommand at the real pake-ssh CLI instead.
    std::env::set_var("PAKE_SSH_PROXY_BIN", env!("CARGO_BIN_EXE_pake-ssh"));

    let (serve_res, connect_res) = tokio::time::timeout(Duration::from_secs(90), async {
        tokio::join!(serve_fut, connect_fut)
    })
    .await
    .expect("builtin pty session completed within 90s");

    // --strict-host-key yes: the client pinned the PAKE-exchanged host key,
    // so ssh's own host key verification must succeed against our temp
    // known_hosts.
    connect_res.expect("connect (real ssh, pty, pinned) failed");
    serve_res.expect("serve (builtin pty) failed");
    let content = std::fs::read_to_string(&marker).expect("marker file exists");
    assert_eq!(content, "builtin-pty-ok");
    let _ = std::fs::remove_file(&marker);
}
