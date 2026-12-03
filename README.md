# pake-ssh

> Ad-hoc peer-to-peer SSH sessions between two machines — both potentially
> behind NAT — authenticated by a one-time **3-word PAKE code** exchanged
> over **untrusted public signaling relays**, with `iroh` QUIC NAT traversal.

**Status:** M1, M1b, M2, M3 and M4 are implemented (see
[Milestones](#milestones)). The CLI works out of the box against public
Nostr relays, Magic Wormhole mailboxes, or both (`hybrid`), with either the
local `sshd` or the built-in in-memory `russh` server; the QuickSupport GUI
builds with `--features gui`.

```text
pake-ssh serve          # on the machine you want to reach
    4321-oatmeal-falcon-velvet        ← share this code out-of-band

pake-ssh connect 4321-oatmeal-falcon-velvet   # on the helper's machine
    → spawns your normal ssh client, P2P, no port forwarding
```

## How it works

1. `serve` generates a one-time code `<slot>-<word1>-<word2>-<word3>`
   (4-digit slot + 3 words from the EFF long list, ~38.8 bits of entropy)
   and publishes a **SPAKE2** initiation to ephemeral Nostr events
   (`kind: 25050`) on redundant public relays and/or a Magic Wormhole
   mailbox, addressed only by a hashed, 10-minute-scoped room tag (nostr)
   or a numeric nameplate (wormhole). Relays never see the words, the iroh
   node id, or any plaintext.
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
5. The host bridges the authenticated stream to its SSH backend:
   * `system` — the local `sshd` (127.0.0.1:22);
   * `builtin` — a full **in-memory `russh` SSH2 server** bound only to the
     authenticated stream (never a TCP port) with an ephemeral Ed25519
     host key, PTY support (`ssh -tt`, window resize) and exec.
6. `connect` hands the tunnel to your normal `ssh` client over a
   Unix-socket `ProxyCommand` (zero listening TCP ports), or
   `--local-port` if you prefer. When the host advertises its ephemeral
   host key, `--strict-host-key accept-new|yes` pins the inner SSH layer
   to the PAKE-exchanged key via a temporary `known_hosts` entry.

## CLI

```text
pake-ssh serve [--backend auto|system|builtin] [--target ADDR:PORT]
               [--words N] [--ttl SECONDS] [--signaling nostr|wormhole|hybrid]
               [--relay URL]… [--iroh-relay URL] [--no-relay]
               [--keep-alive] [--json] [--require-consent]

pake-ssh connect <CODE> [--signaling nostr|wormhole|hybrid] [--relay URL]…
                    [--iroh-relay URL] [--no-relay] [--ssh-bin PATH]
                    [--local-port PORT] [--strict-host-key no|accept-new|yes]
                    [--user NAME] [--ssh-opt OPT]… [-- <SSH_ARGS>…]
```

Signaling notes: `nostr` uses multiple relays for redundancy; `wormhole`
takes a **single** mailbox URL (both peers must use the same server, the
default is `wss://relay.magic-wormhole.io/v1`); `hybrid` publishes on both
stacks and takes whichever path delivers first.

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
{"event":"ready","code":"4321-oatmeal-falcon-velvet","user":"alice","backend":"builtin","target":"","expires_in":180}
{"event":"connecting","peer_user":"bob","peer_os":"Ubuntu 24.04","peer_backend":""}
{"event":"connected","peer_user":"bob","transport":"p2p-or-relay"}
{"event":"disconnected","duration_secs":412}
```

## GUI

Build with the `gui` feature, then run with no arguments (double-click):

```bash
cargo build --release --features gui
./target/release/pake-ssh            # QuickSupport window
./target/release/pake-ssh --code 4321-oatmeal-falcon-velvet   # connect tab
```

Opening the window immediately starts sharing and displays the one-time
code with one-click copy, an Allow/Reject consent modal (on by default), a
live connected banner with a **Disconnect / Kill Session** button, and a
connect tab that opens your terminal emulator (`$TERMINAL`,
`xdg-terminal-exec`, common fallbacks) running `pake-ssh connect <code>`.

## Security properties

* **Offline dictionary attacks are impossible** — SPAKE2 leaks nothing
  verifiable about the code from the transcript; only blinded group
  elements traverse the relays.
* **Active MITM gets exactly one guess** — a wrong key-confirmation MAC
  makes `serve` hard-bail (exit 4) and rotate codes in `--keep-alive`/GUI
  mode; `connect` locks onto a single `serve_nonce` and never retries a
  rejected handshake.
* **Untrusted-relay model** — the relays see only a SHA-256 room tag scoped
  to a 10-minute bucket (nostr) or a numeric nameplate (wormhole), throwaway
  identities, and AEAD ciphertext. `iroh` endpoints are **not** published to
  public DNS discovery; addresses travel only inside the PAKE-encrypted
  envelopes.
* **No listening TCP ports** — the built-in backend runs `russh` on the
  authenticated iroh stream only; the client ingress is a Unix-socket
  `ProxyCommand` (use `--local-port` for an explicit loopback port instead).
* **Inner-layer pinning** — the builtin backend's ephemeral host key is
  advertised inside the authenticated envelope; `--strict-host-key
  yes/accept-new` then verifies ssh's host key against it end-to-end.

### Deviations from the spec (documented)

* SPAKE2 runs on the `spake2` crate's Edwards25519 group rather than
  Ristretto255 — equivalent ~128-bit security; the maintained
  implementation was preferred over a hand-rolled group.
* Wormhole mode claims a self-made random nameplate instead of a
  server-allocated one (the mailbox server creates unknown nameplates and
  enforces the same crowded/reclaimed rules; keeps the adapter API uniform).
* The builtin backend's SSH auth accepts the `none` method: channel
  access is already gated by the PAKE handshake and stream-bind token, so
  SSH-layer credentials would only add friction.
* The sftp subsystem is not yet served by the builtin backend (ssh reports
  "subsystem request failed"); scp-style transfers still work through the
  `system` backend.
* `pake-ssh proxy` uses a Unix-socket path argument rather than fd
  inheritance — same security property (no TCP listener, no secrets on the
  command line).

## Development

```bash
cargo test            # 26 unit tests + 4 offline end-to-end session tests
cargo build --release                 # headless CLI (~21 MB, production)
cargo build --release --features gui  # QuickSupport GUI build
```

The end-to-end tests run the *entire* protocol — SPAKE2, key schedule,
envelopes, iroh dial/accept, stream binding, ingress, ssh spawn and both
bridge directions — over an in-memory signaling mock and loopback iroh,
fully offline; the `builtin` tests drive a real unmodified OpenSSH client
against the in-memory `russh` server through the tunnel (with and without a
forced PTY, and with strict host-key pinning).

Live verification performed: full serve/connect payload round-trips over
the public Nostr relays (`nos.lol`, `relay.snort.social`) **and** the
public Magic Wormhole mailbox (`relay.magic-wormhole.io`).

### Security notes on dependencies

The tree is scanned on every CI run with
[safe-anything](https://github.com/erkamyaman/safe-anything) (code, secrets,
configs, agent setups and every locked dependency against OSV.dev), with
`--fail-on high` as the gate plus a SARIF upload to code scanning.

As of the last scan there are no code, secret or config findings, and five
transitive-dependency advisories — all INFO-level "crate is unmaintained"
notices with **no known exploitable CVE and no patched version**:

| Crate | Pulls in via | In headless CLI? | Fix owner |
|---|---|---|---|
| `chrono` | `iroh` → `netwatch` | yes | iroh (migrate to jiff/time) |
| `ttf-parser` | `eframe` → `winit`/`ab_glyph` | no (GUI build only) | egui/winit (alternative: skrifa) |
| `zvariant` + `zvariant_derive` | `eframe` → `accesskit` AT-SPI | no (GUI build only) | accesskit (merged into zbus 6) |
| `zbus_names` | `eframe` → `accesskit` AT-SPI | no (GUI build only) | accesskit |

These are tracked, not silenced: the CI scan keeps reporting them, and any
high/critical finding (including a future CVE in any of these crates)
fails the build. A clean scan is not a proof of safety — safe-anything
matches known patterns.

One reported vulnerability has been fixed rather than triaged:
`RUSTSEC-2026-0620` (scalar-multiplication bug in curve25519-dalek's
AVX-512 backend, patched in 5.1.0). The old 4.1.3 dependency (via
`spake2` 0.4) and the 5.0.0 dependency (via `iroh`/`russh`) are both gone:
`spake2` is now 0.5.0-pre.0 and the whole graph resolves to the patched
`curve25519-dalek` 5.1.0.

### Milestones

* **M1: hardened 3-word SPAKE2 & public Nostr signaling, iroh QUIC
  endpoint, `system sshd` backend, full CLI + exit codes + JSON events.**
  Done.
* **M1b: Magic Wormhole mailbox adapter + hybrid signaling.** Done.
* **M2: built-in ephemeral `russh` SSH server** (zero-`sshd` hosts), PTY
  resizing, host-key fingerprint advertisement + client pinning. Done
  (sftp subsystem pending).
* **M3: `egui` QuickSupport GUI** — single window, big code, clipboard
  copy, consent dialog, live session banner + kill switch, native-terminal
  connect hand-off. Done (embedded terminal is M3b).
* **M4: release builds** — `.github/workflows` CI (tests on all three OSes)
  and tag-driven release pipeline producing static musl CLI binaries
  (Linux x86_64/aarch64), a macOS universal build, Windows builds, and GUI
  variants per platform. Done.
