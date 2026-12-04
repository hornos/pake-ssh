//! `pake-ssh proxy --unix <PATH>` — the ssh ProxyCommand helper.
//!
//! ssh spawns this program with its stdin/stdout wired to the SSH transport;
//! we pipe those through the Unix socket the parent `connect` process is
//! bridging to the authenticated iroh QUIC stream. This keeps zero listening
//! TCP ports on 127.0.0.1 (spec §6.3).

use crate::error::{AppError, Result};

#[cfg(unix)]
pub fn run(path: &str) -> Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    let stream = UnixStream::connect(path)
        .map_err(|e| AppError::Runtime(format!("connecting IPC socket {path}: {e}")))?;
    let peer = stream
        .try_clone()
        .map_err(|e| AppError::Runtime(format!("cloning IPC socket: {e}")))?;

    // stdin → socket
    let up = std::thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut s = stream;
        let _ = std::io::copy(&mut stdin, &mut s);
        // half-close our writing side so the peer sees EOF
        let _ = s.shutdown(std::net::Shutdown::Write);
    });

    // socket → stdout
    let mut peer = peer;
    let mut stdout = std::io::stdout().lock();
    let mut buf = [0u8; 16 * 1024];
    loop {
        match peer.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if stdout.write_all(&buf[..n]).is_err() {
                    break;
                }
                let _ = stdout.flush();
            }
            Err(_) => break,
        }
    }
    let _ = up.join();
    Ok(())
}

#[cfg(not(unix))]
pub fn run(_path: &str) -> Result<()> {
    Err(AppError::Runtime(
        "ProxyCommand IPC mode requires Unix sockets; use --local-port on this platform".into(),
    ))
}
