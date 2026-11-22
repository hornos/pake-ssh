# pake-ssh

> Ad-hoc peer-to-peer SSH sessions between two machines — both potentially
> behind NAT — authenticated by a one-time **3-word PAKE code** exchanged
> over **untrusted public signaling relays**, with `iroh` QUIC NAT traversal.

**Status:** M1 milestone per `SPEC.md` — hardened 3-word SPAKE2 + multi-relay
Nostr signaling + `iroh` P2P transport + full CLI with `system sshd`
backend. See [Milestones](#milestones) for what is still ahead (built-in
`russh` backend, GUI, release builds).

```
pake-ssh serve          # on the machine you want to reach
    4321-oatmeal-falcon-velvet        ← share this code out-of-band

pake-ssh connect 4321-oatmeal-falcon-velvet   # on the helper's machine
    → spawns your normal ssh client, P2P, no port forwarding
```

## How it works

1. `serve` generates a one-time code `<slot>-<word1>-<word2>-<word3>`
   (4-digit slot + 3 words from the EFF long list, ~38.8 bits of entropy)
   and publishes a **SPAKE2** initiation to ephemeral Nostr events
   (`kind: 25050`) on redundant public relays, addressed only by a hashed,
   10-minute-scoped room tag. Relays never see the words, the iroh node id,
   or any plaintext.
2. `connect` locks onto that initiation, completes the SPAKE2 exchange,
   verifies key confirmation (single attempt, constant time), and both
   peers derive `k_confirm_*`, `k_sig_aead`, `k_quic_psk` via HKDF-SHA256.
3. The two peers exchange their `iroh` `EndpointAddr` descriptors inside
   `ChaCha20-Poly1305(k_sig_aead)` envelopes and immediately drop all relay
   connections.
4. `iroh` punches a direct P2P QUIC connection (encrypted TLS 1.3 relay
   fallback if both NATs block UDP). The first 32 bytes on the stream must
   match `HMAC-SHA256(k_quic_psk, "pake-ssh-stream-bind-v1")`, binding the
   transport cryptographically to the PAKE exchange.
5. `serve` bridges the authenticated stream to the local `sshd`
   (127.0.0.1:22). `connect` hands the tunnel to your normal `ssh` client
   over a Unix-socket `ProxyCommand` (zero listening TCP ports), or
   `--local-port` if you prefer.

## CLI

```text
pake-ssh serve [--backend auto|system|builtin] [--target ADDR:PORT]
               [--words N] [--ttl SECONDS] [--signaling nostr]
               [--relay URL]… [--iroh-relay URL] [--no-relay]
               [--keep-alive] [--json] [--require-consent]

pake-ssh connect <CODE> [--signaling nostr] [--relay URL]…
                    [--iroh-relay URL] [--no-relay] [--ssh-bin PATH]
                    [--local-port PORT] [--strict-host-key no|accept-new|yes]
                    [--user NAME] [-- <SSH_ARGS>…]
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Clean session termination |
| 1 | General runtime or I/O error |
| 2 | Invalid arguments or malformed PAKE code (typos are caught against the wordlist) |
| 3 | Signaling relay failure or timeout (code TTL expired / host not found) |
| 4 | PAKE authentication failed (wrong code — single-attempt bailout on the host, host key-confirmation mismatch on the client, consent rejected) |
| 5 | iroh NAT traversal failed (relay unreachable / `--no-relay`) |
| 6 | Local target refused when `--backend system` forced |

### JSON events

`pake-ssh serve --json` emits one JSON object per line on stdout:

```json
{"event":"ready","code":"4321-oatmeal-falcon-velvet","user":"alice","backend":"system","target":"127.0.0.1:22","expires_in":180}
{"event":"connecting","peer_user":"bob","peer_os":"Ubuntu 24.04","peer_backend":"system"}
{"event":"connected","peer_user":"bob","transport":"p2p-or-relay"}
{"event":"disconnected","duration_secs":412}
```

## Security properties

* **Offline dictionary attacks are impossible** — SPAKE2 leaks nothing
  verifiable about the code from the transcript; only blinded group
  elements traverse the relays.
* **Active MITM gets exactly one guess** — a wrong key-confirmation MAC
  makes `serve` hard-bail (exit 4) and rotate codes in `--keep-alive`/GUI
  mode; `connect` locks onto a single `serve_nonce` and never retries a
  rejected handshake.
* **Untrusted-relay model** — the relays see only a SHA-256 room tag scoped
  to a 10-minute bucket, throwaway secp256k1 identities, and AEAD
  ciphertext. `iroh` endpoints are **not** published to public DNS
  discovery; addresses travel only inside the PAKE-encrypted envelopes.
* **No listening TCP ports** — the built-in backend (M2) binds only to the
  iroh stream; the client ingress is a Unix-socket `ProxyCommand` (use
  `--local-port` for an explicit loopback port instead).

### Deviations from the spec (current build)

* SPAKE2 runs on the `spake2` crate's Edwards25519 group rather than
  Ristretto255 — equivalent ~128-bit security; the audited implementation
  was preferred over a hand-rolled group.
* `--signaling wormhole|hybrid` is stubbed (M1b); use `nostr`.
* `--backend builtin` (embedded `russh` server) is stubbed (M2); `auto`
  currently requires a reachable `--target` sshd.
* The default GUI launch prints a notice (M3).
* `pake-ssh proxy` uses a Unix-socket path argument rather than fd
  inheritance — same security property (no TCP listener, no secrets on the
  command line).

## Development

```bash
cargo test            # 23 unit tests + 2 offline end-to-end session tests
PAKE_SSH_DEBUG=1 cargo test --test e2e -- --nocapture   # relay/bridge traces
cargo build --release
```

The end-to-end tests run the *entire* protocol — SPAKE2, key schedule,
envelopes, iroh dial/accept, stream binding, ingress, ssh spawn and both
bridge directions — over an in-memory signaling mock and loopback iroh,
fully offline.

### Milestones

* **M1 (this build):** hardened 3-word SPAKE2 & public Nostr signaling, iroh
  QUIC endpoint, `system sshd` backend, full CLI + exit codes + JSON events.
* **M1b:** Magic Wormhole / hybrid signaling adapters.
* **M2:** built-in ephemeral `russh` SSH server (zero-`sshd` hosts), PTY
  resizing, SFTP, host-key fingerprint advertisement (`host_key_fp`).
* **M3:** `egui` QuickSupport GUI — single window, big code, clipboard copy,
  consent dialog, live session banner, embedded terminal.
* **M4:** static single-binary release builds for Linux/macOS/Windows.
