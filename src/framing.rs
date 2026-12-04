//! Application-layer AEAD framing for the default protocol v2.
//!
//! iroh's QUIC connection is already TLS-protected, but its node identity is
//! Ed25519-only, so a quantum adversary could in principle impersonate a node.
//! Protocol v2 therefore wraps every byte after the handshake in a second,
//! independent AEAD layer keyed by the ML-KEM + PSK exchange:
//!
//! ```text
//! frame = u32_be(ciphertext_len) || ChaCha20-Poly1305(k_app, nonce, plaintext)
//! nonce = 0u32 || u64_be(counter)          (per direction, unique keys)
//! aad   = u32_be(ciphertext_len)
//! ```
//!
//! Direction separation is provided by distinct `k_app_c2s` / `k_app_s2c`
//! keys. The first c2s frame is the PAKE stream-binding token, so the channel
//! is authenticated before any SSH bytes flow. A clean EOF between frames is
//! propagated as EOF; any tampering is reported as `InvalidData`, which the
//! session layer turns into the spec's authentication failure (exit code 4).

use crate::crypto::{scrub_bytes, Key32};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Maximum plaintext carried by one frame.
pub const MAX_PLAINTEXT: usize = 64 * 1024;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 4;
const AEAD_AAD_LABEL: &[u8] = b"pake-ssh/app-frame/v2";

/// Marker used by the bridge to recognize an authentication failure.
pub const AUTH_FAILURE_MARKER: &str = "pake-ssh app-layer AEAD authentication failed";

fn nonce_for(counter: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&counter.to_be_bytes());
    nonce
}

fn aad_for(ciphertext_len: usize) -> [u8; 8] {
    // Fixed 4-byte domain prefix (the label's first four bytes) plus the
    // authenticated ciphertext length.
    let mut aad = [0u8; 8];
    aad[..4].copy_from_slice(&AEAD_AAD_LABEL[..4]);
    aad[4..].copy_from_slice(&(ciphertext_len as u32).to_be_bytes());
    aad
}

fn auth_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, AUTH_FAILURE_MARKER)
}

/// Writes length-prefixed AEAD frames over an inner `AsyncWrite`.
pub struct AeadFrameWriter<W> {
    inner: W,
    key: Key32,
    counter: u64,
    pending: Vec<u8>,
    pending_written: usize,
}

impl<W: AsyncWrite + Unpin> AeadFrameWriter<W> {
    pub fn new(inner: W, key: Key32) -> Self {
        Self {
            inner,
            key,
            counter: 0,
            pending: Vec::new(),
            pending_written: 0,
        }
    }

    fn seal(&mut self, plaintext: &[u8]) -> io::Result<Vec<u8>> {
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key).expect("32-byte key");
        let ct_len = plaintext.len() + TAG_LEN;
        if ct_len > MAX_PLAINTEXT + TAG_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "app frame exceeds the maximum size",
            ));
        }
        let aad = aad_for(ct_len);
        let mut frame = Vec::with_capacity(HEADER_LEN + ct_len);
        frame.extend_from_slice(&(ct_len as u32).to_be_bytes());
        let next_counter = self
            .counter
            .checked_add(1)
            .ok_or_else(|| io::Error::other("app frame nonce counter exhausted"))?;
        let nonce = nonce_for(self.counter);
        self.counter = next_counter;
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| io::Error::other("app frame encryption failed"))?;
        frame.extend_from_slice(&ct);
        Ok(frame)
    }

    fn poll_flush_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.pending_written < self.pending.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.pending[self.pending_written..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "inner stream closed while writing an app frame",
                    )))
                }
                Poll::Ready(Ok(n)) => self.pending_written += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.pending.clear();
        self.pending_written = 0;
        Poll::Ready(Ok(()))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for AeadFrameWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Finish the previous frame before accepting more plaintext.
        if !this.pending.is_empty() {
            match this.poll_flush_pending(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {}
            }
        }
        let take = buf.len().min(MAX_PLAINTEXT);
        this.pending = this.seal(&buf[..take])?;
        this.pending_written = 0;
        // Opportunistically write the frame; leftovers are flushed later.
        if let Poll::Ready(Err(e)) = this.poll_flush_pending(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.poll_flush_pending(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            other => other,
        }
    }
}

impl<W> Drop for AeadFrameWriter<W> {
    fn drop(&mut self) {
        scrub_bytes(&mut self.key);
    }
}

/// Reads length-prefixed AEAD frames from an inner `AsyncRead`.
pub struct AeadFrameReader<R> {
    inner: R,
    key: Key32,
    counter: u64,
    header: [u8; HEADER_LEN],
    header_filled: usize,
    ciphertext: Vec<u8>,
    ciphertext_filled: usize,
    plaintext: Vec<u8>,
    plaintext_pos: usize,
    eof: bool,
}

impl<R> AeadFrameReader<R> {
    pub fn new(inner: R, key: Key32) -> Self {
        Self {
            inner,
            key,
            counter: 0,
            header: [0u8; HEADER_LEN],
            header_filled: 0,
            ciphertext: Vec::new(),
            ciphertext_filled: 0,
            plaintext: Vec::new(),
            plaintext_pos: 0,
            eof: false,
        }
    }
}

impl<R: AsyncRead + Unpin> AeadFrameReader<R> {
    fn reset_frame(&mut self) {
        self.header = [0u8; HEADER_LEN];
        self.header_filled = 0;
        self.ciphertext.clear();
        self.ciphertext_filled = 0;
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for AeadFrameReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.plaintext_pos < this.plaintext.len() {
                let avail = &this.plaintext[this.plaintext_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.plaintext_pos += n;
                return Poll::Ready(Ok(()));
            }
            if !this.plaintext.is_empty() {
                this.plaintext.clear();
                this.plaintext_pos = 0;
            }
            if this.eof {
                return Poll::Ready(Ok(()));
            }
            if buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }

            // 1. Read the 4-byte ciphertext-length header.
            while this.header_filled < HEADER_LEN {
                let mut tmp = [0u8; HEADER_LEN];
                let mut rb = ReadBuf::new(&mut tmp[..HEADER_LEN - this.header_filled]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            if this.header_filled == 0 {
                                this.eof = true;
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated app frame header",
                            )));
                        }
                        let start = this.header_filled;
                        this.header[start..start + n].copy_from_slice(&tmp[..n]);
                        this.header_filled += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // 2. Allocate the ciphertext buffer from the authenticated length.
            if this.ciphertext.is_empty() {
                let ct_len = u32::from_be_bytes(this.header) as usize;
                if !(TAG_LEN..=MAX_PLAINTEXT + TAG_LEN).contains(&ct_len) {
                    return Poll::Ready(Err(auth_error()));
                }
                this.ciphertext = vec![0u8; ct_len];
                this.ciphertext_filled = 0;
            }

            // 3. Read the ciphertext.
            while this.ciphertext_filled < this.ciphertext.len() {
                let start = this.ciphertext_filled;
                let mut rb = ReadBuf::new(&mut this.ciphertext[start..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                    Poll::Ready(Ok(())) => {
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated app frame ciphertext",
                            )));
                        }
                        this.ciphertext_filled += n;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }

            // 4. Decrypt and authenticate.
            let Some(next_counter) = this.counter.checked_add(1) else {
                return Poll::Ready(Err(io::Error::other("app frame nonce counter exhausted")));
            };
            let cipher = ChaCha20Poly1305::new_from_slice(&this.key).expect("32-byte key");
            let nonce = nonce_for(this.counter);
            let aad = aad_for(this.ciphertext.len());
            match cipher.decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &this.ciphertext,
                    aad: &aad,
                },
            ) {
                Ok(plain) => {
                    this.counter = next_counter;
                    this.plaintext = plain;
                    this.plaintext_pos = 0;
                    this.reset_frame();
                }
                Err(_) => return Poll::Ready(Err(auth_error())),
            }
        }
    }
}

impl<R> Drop for AeadFrameReader<R> {
    fn drop(&mut self) {
        scrub_bytes(&mut self.key);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn roundtrip_and_eof() {
        let (client, server) = tokio::io::duplex(4096);
        let key = [7u8; 32];
        let mut writer = AeadFrameWriter::new(client, key);
        let mut reader = AeadFrameReader::new(server, key);
        writer.write_all(b"hello world").await.unwrap();
        writer.flush().await.unwrap();
        let mut out = [0u8; 11];
        reader.read_exact(&mut out).await.unwrap();
        assert_eq!(&out, b"hello world");
        writer.shutdown().await.unwrap();
        drop(writer);
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn large_payload_roundtrip() {
        let (client, server) = tokio::io::duplex(8192);
        let key = [9u8; 32];
        let writer = AeadFrameWriter::new(client, key);
        let reader = AeadFrameReader::new(server, key);
        let data: Vec<u8> = (0..(MAX_PLAINTEXT * 2 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = data.clone();
        let write_task = tokio::spawn(async move {
            let mut writer = writer;
            writer.write_all(&data).await.unwrap();
            writer.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        let mut reader = reader;
        reader.read_to_end(&mut got).await.unwrap();
        write_task.await.unwrap();
        assert_eq!(got, expected);
    }

    #[tokio::test]
    async fn tamper_is_detected() {
        let key = [3u8; 32];
        let mut wire = Vec::new();
        {
            let mut writer = AeadFrameWriter::new(&mut wire, key);
            writer.write_all(b"secret").await.unwrap();
            writer.flush().await.unwrap();
        }
        let last = wire.len() - 1;
        wire[last] ^= 1;
        // Feed the corrupted frame directly into a reader via a duplex pair.
        let (mut tx, rx) = tokio::io::duplex(4096);
        tx.write_all(&wire).await.unwrap();
        drop(tx);
        let mut reader = AeadFrameReader::new(rx, key);
        let err = reader.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains(AUTH_FAILURE_MARKER));
    }

    #[tokio::test]
    async fn direction_keys_are_separate() {
        let (a, b) = tokio::io::duplex(4096);
        let mut w = AeadFrameWriter::new(a, [1u8; 32]);
        w.write_all(b"x").await.unwrap();
        w.flush().await.unwrap();
        let mut r = AeadFrameReader::new(b, [2u8; 32]);
        let mut out = Vec::new();
        assert!(r.read_to_end(&mut out).await.is_err());
    }

    #[tokio::test]
    async fn nonce_counter_exhaustion_fails_closed() {
        let (a, _b) = tokio::io::duplex(4096);
        let mut w = AeadFrameWriter::new(a, [1u8; 32]);
        w.counter = u64::MAX;
        let err = w.write_all(b"x").await.unwrap_err();
        assert!(err.to_string().contains("exhausted"));
    }
}
