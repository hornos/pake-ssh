# Technical Specification: `pake-ssh`

**Version:** 2.0.0
**Status:** Implemented, as described in this document
**Scope:** This document describes the software as it exists in this
repository. Anything that is designed but not implemented is listed explicitly
in [§12](#12-not-implemented--known-limitations) and is not described anywhere
else as if it worked.

---

## Table of contents

1. [Overview](#1-overview)
2. [Concepts and terminology](#2-concepts-and-terminology)
3. [System architecture](#3-system-architecture)
4. [Command-line interface](#4-command-line-interface)
5. [One-time code format and entropy](#5-one-time-code-format-and-entropy)
6. [Signaling layer](#6-signaling-layer)
7. [Authenticated key agreement](#7-authenticated-key-agreement)
8. [Transport: `iroh` QUIC and the stream-binding token](#8-transport-iroh-quic-and-the-stream-binding-token)
9. [Application-layer AEAD framing (protocol v2)](#9-application-layer-aead-framing-protocol-v2)
10. [SSH backends and client hand-off](#10-ssh-backends-and-client-hand-off)
11. [Graphical user interface](#11-graphical-user-interface)
12. [Not implemented / known limitations](#12-not-implemented--known-limitations)
13. [Security model and threat analysis](#13-security-model-and-threat-analysis)
14. [Error handling and exit codes](#14-error-handling-and-exit-codes)
15. [Timers and constants](#15-timers-and-constants)
16. [Testing and verification](#16-testing-and-verification)
17. [Build, continuous integration and releases](#17-build-continuous-integration-and-releases)
18. [Source layout](#18-source-layout)

---

## 1. Overview

`pake-ssh` establishes an **ad-hoc, peer-to-peer SSH session** between two
machines that may both sit behind NAT or a stateful firewall. The peers find
each other through **public signaling relays** that are treated as hostile,
agree on keys using a **one-time code** read out-of-band, and then carry the
SSH traffic over an `iroh` QUIC connection (direct UDP when possible, an
encrypted relay otherwise).

Two protocol versions exist:

| | Protocol v2 (default) | Protocol v1 (`--no-pqc`) |
|---|---|---|
| Key agreement | ML-KEM-768 + a 256-bit pre-shared key derived from a 10-word code | SPAKE2 over Curve25519 with a 3-word code |
| Code entropy | ≈ 142 bits | ≈ 52 bits |
| Transport policy | TLS 1.3 with the hybrid `X25519MLKEM768` group only; extra AEAD layer over QUIC; SSH key exchange pinned | library defaults |
| Resistant to a quantum computer | Yes for confidentiality and peer authentication (see [§13.3](#133-post-quantum-analysis)) | No |
| Selected by | default on both peers | `--no-pqc` on both peers |

Design goals, in priority order:

1. **Untrusted-relay security.** Every relay may be curious and active. Relays
   must never learn the code, the peers' `iroh` node identities, usernames,
   addresses, or any plaintext, and must not be able to impersonate a peer.
2. **No infrastructure of your own.** Public relays are enough for a session.
   Private relays are supported but never required.
3. **One short-lived secret.** The only thing the two users exchange is a
   one-time code. There are no accounts, long-term keys, or configuration
   files.
4. **Fail closed.** If a required algorithm, relay or peer is unavailable,
   the session fails. It never silently falls back to weaker cryptography.
5. **The user's own SSH.** The helper keeps using the normal `ssh` client;
   the host needs either a local `sshd` or nothing at all.

---

## 2. Concepts and terminology

| Term | Meaning |
|---|---|
| **host** | The machine that is being connected to. Runs `pake-ssh serve`. |
| **helper** | The person and machine that connects. Runs `pake-ssh connect`. |
| **code** | The one-time secret `<slot>-<word>-<word>-…`, shared out-of-band. |
| **slot** | The 4-digit number at the start of the code. Selects the signaling room. |
| **relay** | A public server that forwards signaling messages or QUIC traffic. Never trusted. |
| **protocol v2** | The default post-quantum protocol (ML-KEM-768 + PSK). |
| **protocol v1** | The classical protocol (SPAKE2), selected with `--no-pqc`. |
| **signaling** | The exchange of the three handshake messages (`Msg1`–`Msg3`). |
| **session keys** | The keys both peers derive from the handshake. |
| **bind token** | A 32-byte value that proves a QUIC stream belongs to the handshake. |
| **backend** | What the host bridges the tunnel to: the local `sshd` (`system`) or the built-in `russh` server (`builtin`). |

Roles in this document: `serve` is the host-side process, `connect` is the
helper-side process.

---

## 3. System architecture

```text
        host (behind NAT)                                    helper (behind NAT)
┌──────────────────────────────┐                   ┌──────────────────────────────┐
│  system sshd   or   built-in │                   │  the user's own `ssh` client │
│  russh server (in memory)    │                   │  (unmodified OpenSSH)        │
│         ▲                    │                   │              ▲               │
│         │ raw SSH bytes      │                   │  stdin/stdout│ or 127.0.0.1  │
│         │                    │                   │  (Unix socket│  loopback)   │
│  ┌──────┴───────────────┐    │                   │   ┌──────────┴───────────┐  │
│  │ pake-ssh serve       │    │                   │   │ pake-ssh connect     │  │
│  │  • signaling         │    │                   │   │  • signaling         │  │
│  │  • key agreement     │    │                   │   │  • key agreement     │  │
│  │  • app-layer AEAD    │    │                   │   │  • app-layer AEAD    │  │
│  │  • iroh endpoint     │◄───┼── QUIC (TLS 1.3)──┼──►│  • iroh endpoint     │  │
│  └──────────┬───────────┘    │ direct UDP, or an │   └──────────┬───────────┘  │
└─────────────┼────────────────┘ encrypted relay  └─────────────┼────────────────┘
              │ Msg1, Msg3 (public)                           │ Msg2 (public)
              ▼                                               ▼
     ┌────────────────────────────────────────────────────────────────┐
     │  signaling relays:  Nostr relays (wss)  and/or  Magic Wormhole │
     │  mailbox (wss)   — untrusted, may record and tamper            │
     └────────────────────────────────────────────────────────────────┘
```

### 3.1 Session sequence (protocol v2)

```text
host (serve)                              helper (connect)
────────────                              ───────────────
resolve backend, code = slot + 10 words
iroh endpoint (ALPN pake-ssh/v2)
ML-KEM-768 key pair (dk, ek)
Msg1 {serve_nonce, ek}      ────────────►  collect Msg1 candidates
                                          choose the freshest
                                          (ct, ss) = Encapsulate(ek)
                                          psk = HKDF(code)
                                          keys = HKDF(psk ‖ ss ‖ transcript)
                                          mac_connect = HMAC(keys, transcript)
            ◄────────────  Msg2 {connect_nonce, ct, mac_connect, enc(addr)}
ss = Decapsulate(dk, ct)
keys = HKDF(psk ‖ ss ‖ transcript)
verify mac_connect           (one attempt; mismatch ⇒ exit 4)
optional consent prompt
Msg3 {mac_serve, enc(payload)} ──────────►  verify mac_serve
close signaling sockets                   close signaling sockets
            ◄─── QUIC connection (connect dials host's address) ───
            ◄─── AEAD frame #0 = bind token ───
verify bind token
            ◄─── AEAD frames: SSH bytes, both directions ───►
```

Protocol v1 differs only in the key-agreement step: the host sends a blinded
SPAKE2 element instead of an ML-KEM key, and there is no application-layer
AEAD.

### 3.2 Components

| Component | Responsibility |
|---|---|
| `code` | Generate, parse and validate the one-time code. |
| `wordlist` | The embedded EFF long wordlist. |
| `signaling::nostr` | Publish and subscribe on public Nostr relays. |
| `signaling::wormhole` | Publish and subscribe on a Magic Wormhole mailbox. |
| `protocol` | Wire messages, peer payload, message decoding and validation. |
| `crypto` | Key schedule, key-confirmation MACs, AEAD envelopes, bind token. |
| `pqc` | The strict TLS configuration used by protocol v2. |
| `framing` | The application-layer AEAD framing used by protocol v2. |
| `transport` | The `iroh` endpoint lifecycle. |
| `session` | `serve` / `connect` orchestration, bridging, SSH client hand-off. |
| `backend` | Choosing between the system `sshd` and the built-in server. |
| `auth` | SSH key-policy resolution for the built-in server (`authorized_keys` parsing, key gate). |
| `builtin` | The in-memory `russh` SSH server. |
| `proxy` | The `ssh` `ProxyCommand` helper. |
| `gui` | The QuickSupport-style window (optional `gui` feature). |

---

## 4. Command-line interface

### 4.1 `pake-ssh` (no subcommand)

```text
pake-ssh [--gui] [--tab <share|connect>] [--code <CODE>]
```

Without a subcommand the program starts the graphical user interface
([§11](#11-graphical-user-interface)), provided it was built with the `gui`
feature. `--code` opens the window on the Connect tab with the code filled in.
A build without the `gui` feature prints how to obtain the GUI and exits with
code 1.

### 4.2 `pake-ssh serve`

Starts the host side: publishes a code, waits for one helper, authenticates
it and bridges the tunnel to an SSH backend.

```text
pake-ssh serve [--backend auto|system|builtin] [--target ADDR:PORT] [--words N]
               [--ttl SECONDS] [--signaling nostr|wormhole|hybrid]
               [--relay URL]… [--iroh-relay URL] [--no-relay] [--keep-alive]
               [--json] [--require-consent] [--auto-accept]
               [--auth-policy auto|keys|code] [--authorized-keys PATH] [--no-pqc]
```

| Flag | Default | Meaning |
|---|---|---|
| `--backend <MODE>` | `auto` | `auto`: use the system `sshd` if `--target` accepts a TCP connection, otherwise the built-in server. `system`: only the system `sshd`; exit 6 if it is unreachable. `builtin`: only the built-in server. |
| `--target <ADDR:PORT>` | `127.0.0.1:22` | Address of the local SSH server for the `system` backend. Must be an explicit `IP:PORT` pair; `auto` mode probes it with a 500 ms connect timeout. |
| `--words <N>` | `10` (`3` with `--no-pqc`) | Number of words in the code, from 3 to 12. Below 10 requires `--no-pqc`. |
| `--ttl <SECONDS>` | `180` | How long an unclaimed code stays valid. The same deadline also bounds the QUIC connection once a helper has authenticated. |
| `--signaling <MODE>` | `nostr` | `nostr`, `wormhole` or `hybrid`. Both peers must use a mode that reaches the same relays. |
| `--relay <URL>` | built-in list | Signaling relay URL(s); may be repeated. `nostr` and `hybrid` accept several `ws://` or `wss://` URLs; `wormhole` accepts exactly one. |
| `--iroh-relay <URL>` | `iroh` defaults | A private `iroh` relay to use instead of the public ones. |
| `--no-relay` | off | Forbid the `iroh` relay fallback. The connection must be direct UDP or it fails (exit 5). |
| `--keep-alive` | off | After a session ends, generate a fresh slot and code and wait for the next helper instead of exiting. |
| `--json` | off | Print machine-readable events on stdout ([§4.5](#45-json-events)). |
| `--require-consent` | off | Ask before attaching the shell ([§4.6](#46-consent)). |
| `--auto-accept` | off | Accept without a prompt (the default behaviour). Mutually exclusive with `--require-consent`. |
| `--auth-policy <MODE>` | `auto` | Built-in backend SSH key policy ([§6.2](#62-builtin-backend)). `auto`: require publickey auth when an authorized_keys file with ≥1 valid entry exists; `keys`: require it, fail closed at startup otherwise; `code`: never require it. The `system` backend ignores both flags — sshd owns that policy. |
| `--authorized-keys <PATH>` | `~/.ssh/authorized_keys` | Where the accepted public keys are read. Option prefixes are tolerated but not enforced. Per-session file resolution: `--keep-alive` re-reads it for every new code. |
| `--no-pqc` | off | Use protocol v1 ([§7.4](#74-protocol-v1--no-pqc)). |

Output: without `--json`, the code and status lines go to stderr in
human-readable form. With `--json`, events go to stdout and progress notes
may still appear on stderr.

### 4.3 `pake-ssh connect <CODE>`

Starts the helper side: finds the host for `CODE`, authenticates, opens the
tunnel and runs the local `ssh` client over it. The process exits when `ssh`
exits, and returns `ssh`'s exit status.

```text
pake-ssh connect <CODE> [--signaling nostr|wormhole|hybrid] [--relay URL]…
                        [--iroh-relay URL] [--no-relay] [--ssh-bin PATH]
                        [--local-port PORT] [--strict-host-key no|accept-new|yes]
                        [--user NAME] [-i FILE]… [--identities-only]
                        [--ssh-opt OPT]… [--no-pqc] [-- <SSH_ARGS>…]
```

| Flag | Default | Meaning |
|---|---|---|
| `CODE` | required | The one-time code. Matching is case-insensitive; `-` or whitespace may separate the parts. |
| `--signaling`, `--relay`, `--iroh-relay`, `--no-relay` | as for `serve` | Must match the host's choices. |
| `--ssh-bin <PATH>` | `ssh` | The OpenSSH client to run. |
| `--local-port <PORT>` | `0` | Bind `127.0.0.1:PORT` for `ssh` instead of the Unix-socket `ProxyCommand`. `0` means "use the Unix socket". |
| `--strict-host-key <POLICY>` | `no` | Host-key policy passed to `ssh`: `no`, `accept-new` or `yes`. With `accept-new` or `yes`, the built-in backend's advertised key is pinned ([§10.3](#103-host-key-pinning)). |
| `--user <NAME>` | host's user | Overrides the username. |
| `-i, --identity <FILE>` | agent + defaults | SSH identity file, forwarded to the local `ssh` as `-i` (inserted before the destination, ahead of `--ssh-opt` values). Missing file ⇒ usage error (exit 2) before signaling. Key-based login works without this flag: `ssh` offers the agent and default identities on its own. |
| `--identities-only` | off | Adds `-o IdentitiesOnly=yes`: only `-i` files are tried, never the agent. |
| `--ssh-opt <OPT>` | none | Extra argument inserted before the destination, for example `--ssh-opt=-tt`. May be repeated. |
| `-- <SSH_ARGS>…` | none | Arguments placed after the destination, i.e. the remote command. |
| `--no-pqc` | off | Use protocol v1. Required for a code with fewer than 10 words. |

The code is validated before any network activity: an unknown word, too few
words, or (in the default mode) fewer than 10 words is a usage error (exit 2).
In the default mode the local `ssh` is also checked first with `ssh -Q`; if it
does not list the pinned algorithms ([§10.3](#103-host-key-pinning)) the
command exits with code 2 before signaling.

### 4.4 `pake-ssh proxy --unix <PATH>`

Internal command used as the `ProxyCommand`. It copies its stdin to the named
Unix socket and the socket's data to its stdout. It takes no secret: the
socket only exists while a `connect` process is running, and the tunnel behind
it is already authenticated. Users do not run it directly.

### 4.5 JSON events

`pake-ssh serve --json` prints one object per line on stdout. Unknown fields
may be added in later versions; consumers must ignore them.

```json
{"event":"ready","code":"4321-oatmeal-falcon-velvet-acorn-…","user":"alice","backend":"built-in ephemeral SSH (russh)","target":"","expires_in":180,"auth":"code + ssh key (2 accepted)"}
{"event":"connecting","peer_user":"bob","peer_os":"Ubuntu 24.04","peer_backend":""}
{"event":"connected","peer_user":"bob","transport":"p2p-or-relay"}
{"event":"disconnected","duration_secs":412}
{"event":"rotating","note":"generating a fresh slot and code"}
```

| Event | Fields | Meaning |
|---|---|---|
| `ready` | `code`, `user`, `backend`, `target`, `expires_in`, `auth` | The code is valid. `backend` is a human-readable name; `target` is the `system` backend address or empty. `auth` describes the built-in key policy (`code only`, `code + ssh key (N accepted)`) and is empty for the system backend. |
| `connecting` | `peer_user`, `peer_os`, `peer_backend` | A helper completed the handshake and (if enabled) is awaiting consent. `peer_backend` is empty because the helper does not advertise one. |
| `connected` | `peer_user`, `transport` | The QUIC stream was authenticated. `transport` is `direct` with `--no-relay`, otherwise `p2p-or-relay`. |
| `disconnected` | `duration_secs` | The session ended. |
| `rotating` | `note` | `--keep-alive`: a new code follows. |

### 4.6 Consent

By default a CLI `serve` accepts an authenticated helper without asking. With
`--require-consent`, the host shows the helper's advertised username and
operating system and reads an answer from the terminal. Any answer other than
`y` or `yes` aborts with exit 4, before the host's address is disclosed to the
helper. The GUI always asks, through a dialog.

The peer description shown in the prompt is supplied by the peer and is
authenticated by the handshake, but it is not independently verified; it
identifies who holds the code, nothing more.

### 4.7 Environment

| Variable | Effect |
|---|---|
| `PAKE_SSH_PROXY_BIN` | Overrides the binary used in the `ProxyCommand`. Intended for the test-suite; not needed in normal use. |

---

## 5. One-time code format and entropy

```text
<slot>-<word_1>-<word_2>-…-<word_n>
```

**Generation.** `slot` is drawn uniformly from `1000`–`9999`. Each word is
drawn uniformly from the 7,772 usable entries of the EFF long wordlist using
the operating system's random source. Four list entries contain a hyphen
(`drop-down`, `felt-tip`, `t-shirt`, `yo-yo`) and are never generated, because
a hyphen-separated code could not be read back unambiguously.

**Parsing.** Input is trimmed and lower-cased, then split on `-` and
whitespace. The first part must be an integer from 1 to 9999; every remaining
part must be a word of the list. Between 3 and 12 words are accepted. An
unknown word fails immediately with exit 2, so a typo never consumes the
host's single handshake attempt.

**Entropy.**

| Words | From the words | From the slot | Total |
|---|---|---|---|
| 3 (protocol v1) | 38.8 bits | 13.3 bits | ≈ 52 bits |
| 10 (protocol v2 default) | 129.3 bits | 13.3 bits | ≈ 142 bits |
| 12 (maximum) | 155.1 bits | 13.3 bits | ≈ 168 bits |

Protocol v2 requires at least 10 words because the code is the pre-shared key
of the key agreement. Protocol v1 can work with a 3-word code only because
SPAKE2 gives an online attacker exactly one guess per code.

**Use.** In protocol v1 the normalized code string is the SPAKE2 password. In
protocol v2 it is the input from which the 256-bit pre-shared key is derived
([§7.3](#73-protocol-v2-key-schedule)). In both cases the secret is derived
from the exact normalized string, so both peers must enter the same code.

---

## 6. Signaling layer

The signaling layer carries the three public handshake messages. It provides
two operations, `publish(content)` and `recv()`, and is expected to be
unreliable and hostile: messages may be lost, duplicated, reordered, recorded,
modified or invented.

### 6.1 Room addressing

The secret words are never used to address a room. Rooms are selected by the
slot alone, so every code with the same slot shares a room for a short time.

**Nostr room tag.** A Nostr event is tagged with a SHA-256 hash of the slot
and a 10-minute time bucket:

```text
room_tag = hex(SHA-256("pake-ssh:nostr-room:v1:" ‖ slot ‖ ":" ‖ bucket))
bucket   = floor(unix_time / 600)
```

A peer subscribes to the tags of the previous, current and next bucket, which
tolerates ±10 minutes of clock difference. Reusing a slot later therefore
yields a different room.

**Wormhole nameplate.** The slot is used directly as the numeric nameplate of
the mailbox application `pake-ssh.dev/v1`.

### 6.2 Nostr adapter (`--signaling nostr`)

* Default relays: `wss://relay.damus.io`, `wss://relay.primal.net`,
  `wss://relay.snort.social`. Replace with `--relay`. All three accept
  protocol v2's TLS requirements; a relay that does not is reported on
  stderr as unavailable and skipped.
* Each session creates a throwaway secp256k1 key. Events are of kind `25050`
  and are signed (BIP340 Schnorr). The key is discarded with the session and
  identifies nothing.
* The host publishes to every relay it is connected to and considers the
  publish complete when at least one relay acknowledges it (8 s timeout).
* **Repeated announcement.** Some public relays accept an event without
  storing it and deliver it only to clients that are subscribed at that
  moment. While the host waits for a helper it therefore publishes `Msg1`
  again every 5 seconds until the TTL expires. The message is identical each
  time; stored-event relays answer "duplicate", and the helper removes
  repeated announcements by `serve_nonce`. The Wormhole mailbox stores
  messages, so this applies to Nostr and hybrid mode only.
* Each relay prints one status line on stderr when it connects or when its
  20 s connection budget runs out, for example
  `pake-ssh: signaling relay wss://… unavailable (reason)`.
* Incoming events are accepted only if the signature verifies, the event id
  matches, the event carries a room tag of this session, and its content has
  not been seen before. Each relay's `created_at` is kept with the message so
  the helper can prefer fresher candidates.
* Startup waits up to 15 s for at least one relay; if none connects the
  command fails with exit 3.

### 6.3 Wormhole adapter (`--signaling wormhole`)

* Default mailbox: `wss://relay.magic-wormhole.io/v1`. `--relay` replaces it
  and must name the same server on both peers.
* Wire flow: `bind`, `claim {nameplate}`, `claimed {mailbox}`, `open
  {mailbox}`, then `add {phase, body}` to send and `message {side, phase,
  body}` to receive, and `close` at the end.
* Each peer uses a random side identifier and ignores echoes of its own
  messages.

### 6.4 Hybrid adapter (`--signaling hybrid`)

Runs the Nostr and Wormhole adapters at once, publishes on both, becomes ready
as soon as either is, and yields whichever message arrives first. It fails
only if both stacks fail to become ready.

### 6.5 Transport security of the signaling sockets

Signaling connections are TLS WebSocket connections verified against the
Mozilla root store. In protocol v2 they additionally require TLS 1.3 and the
hybrid `X25519MLKEM768` key exchange ([§8.3](#83-tls-policy)). A relay that
cannot negotiate these is not used and the command fails (exit 3).

---

## 7. Authenticated key agreement

### 7.1 Common structure

Both protocols use three messages. All binary fields are hex-encoded.

```text
Msg1  host   → room   { v, role:"serve",   …public key agreement material… }
Msg2  helper → room   { v, role:"connect", …, mac_connect, enc_addr_connect }
Msg3  host   → room   { v, role:"serve",   mac_serve, enc_payload_serve }
```

`v` is `2` for protocol v2 and `1` for protocol v1. A peer accepts only the
version it is running; a message of the other version is ignored, never
negotiated. Both nonces are 16 random bytes.

`enc_addr_connect` and `enc_payload_serve` are AEAD envelopes ([§7.5](#75-aead-envelopes))
under `k_sig_aead` containing a JSON `PeerPayload`:

| Field | Present in | Meaning |
|---|---|---|
| `endpoint_addr` | both | The sender's `iroh` address. |
| `username` | both | The advertised username. |
| `os` | both | The advertised operating system. |
| `backend` | host | `system` or `builtin`; empty from the helper. |
| `host_key_fp` | host, `builtin` | SHA-256 fingerprint of the built-in server's host key. |
| `host_pubkey` | host, `builtin` | The built-in server's public key in OpenSSH format, for pinning. |

The helper's address is therefore only disclosed to a peer that proved the
code, and the host's address only after the host has verified the helper and
obtained consent.

### 7.2 Key-confirmation MACs

Both protocols use the same confirmation shape with protocol-specific labels.

```text
mac_connect = HMAC-SHA-256(k_confirm_connect, label_connect ‖ handshake-specific data)
mac_serve   = HMAC-SHA-256(k_confirm_serve,   label_serve ‖ mac_connect)
```

Comparison is constant-time. `mac_serve` chains over `mac_connect`, so each
peer proves possession of the same keys and of the same transcript.

### 7.3 Protocol v2 key schedule

```text
psk        = HKDF-SHA-256(ikm = utf8(code), salt = "pake-ssh/psk-salt/v2")
             expanded with info "pake-ssh/psk/v2"           → 32 bytes
transcript = SHA-256("pake-ssh/transcript/v2" ‖ serve_nonce ‖ ek ‖ connect_nonce ‖ ct)
ikm        = psk ‖ mlkem_shared_secret ‖ transcript
salt       = serve_nonce ‖ connect_nonce
```

From `ikm` and `salt`, HKDF-SHA-256 expands six 32-byte keys:

| Key | HKDF `info` | Purpose |
|---|---|---|
| `k_confirm_connect` | `pake-ssh/k/confirm-connect/v2` | Helper's confirmation MAC. |
| `k_confirm_serve` | `pake-ssh/k/confirm-serve/v2` | Host's confirmation MAC. |
| `k_sig_aead` | `pake-ssh/k/sig-aead/v2` | Envelopes in `Msg2` and `Msg3`. |
| `k_quic_psk` | `pake-ssh/k/quic-psk/v2` | Stream-binding token. |
| `k_app_c2s` | `pake-ssh/k/app-c2s/v2` | Application-layer AEAD, helper → host. |
| `k_app_s2c` | `pake-ssh/k/app-s2c/v2` | Application-layer AEAD, host → helper. |

The MAC labels are `pake-ssh/mac-connect/v2` (with `transcript`) and
`pake-ssh/mac-serve/v2` (with `mac_connect`).

**Message fields.**

* `Msg1`: `ek` is the 1184-byte ML-KEM-768 encapsulation key.
* `Msg2`: `ct` is the 1088-byte ML-KEM-768 ciphertext.
* A field of the wrong length is treated as malformed ([§7.6](#76-error-handling-in-the-handshake)).

**Why the PSK is combined with the KEM.** ML-KEM alone would let anyone who
sees `Msg1` complete the handshake, because `ek` is public. The PSK makes the
exchange authenticated. Combining both (rather than using the PSK alone)
keeps the session confidential even if the same code were reused, and keeps
it secure if either component is attacked individually. A tampered `ek` or
`ct` changes the transcript and the ML-KEM secret, so the confirmation MACs
fail.

**Randomness.** ML-KEM key generation and encapsulation use the operating
system's random source through the `ml-kem` crate.

### 7.4 Protocol v1 (`--no-pqc`)

The host is SPAKE2 side B and the helper side A, with identities
`pake-ssh/serve/v1` and `pake-ssh/connect/v1`, over the `spake2` crate's
Edwards25519 group.

```text
Msg1: x_star = blinded element from the host's scalar x
Msg2: y_star = blinded element from the helper's scalar y
transcript = SHA-256("pake-ssh/transcript/v1" ‖ serve_nonce ‖ x_star ‖ connect_nonce ‖ y_star)
ikm = SPAKE2 shared secret ‖ transcript ;  salt = serve_nonce ‖ connect_nonce
```

HKDF-SHA-256 expands `k_confirm_connect`, `k_confirm_serve`, `k_sig_aead` and
`k_quic_psk` with the same `info` strings as above but ending in `/v1`.
`mac_connect` is computed over
`"pake-ssh/mac-connect/v1" ‖ serve_nonce ‖ x_star ‖ connect_nonce ‖ y_star`.
Two further keys `k_app_c2s` and `k_app_s2c` are derived for uniformity but
are not used in v1.

A 3-word code has about 52 bits of entropy, which is enough only because an
attacker gets one online guess per code. The SPAKE2 transcript cannot be used
to test guesses offline on a classical computer. This protocol is not
resistant to a quantum computer ([§13.3](#133-post-quantum-analysis)).

### 7.5 AEAD envelopes

```text
envelope = nonce (12 bytes, random) ‖ ChaCha20-Poly1305(key, nonce, plaintext)
```

The 16-byte authentication tag is appended to the ciphertext. Decryption of a
tampered or truncated envelope is an authentication failure (exit 4).

### 7.6 Error handling in the handshake

**Host side — one attempt.** The host waits for a `Msg2` of its own protocol
version. The first well-formed-enough `Msg2` is the single attempt: its fields
are decoded, the keys derived, and `mac_connect` verified once. Any failure —
wrong code, a tampered message, a malformed field — aborts with exit 4 and
the code is never reused. Messages of the other version, echoes of its own
`Msg1`, undecodable JSON and other roles are ignored without consuming the
attempt. If the TTL expires first, the host exits with code 3.

**Helper side — candidates.** Several hosts may have used the same slot in
the same 10-minute bucket, so the helper may see several `Msg1` messages. It
collects them for up to 45 s, stops 2 s after the first one arrives, removes
duplicates by `serve_nonce`, and sorts them newest first by relay timestamp.
It tries at most three candidates:

| Outcome for a candidate | Action |
|---|---|
| `Msg1` cannot be decoded, has an invalid key or blinded point | Skip; try the next candidate. |
| No valid `Msg3` within 20 s, or all relays disconnect | Skip; try the next candidate. |
| A well-formed `Msg3` whose `mac_serve` is wrong | **Abort with exit 4.** Do not try another candidate. |
| `mac_serve` is correct but the payload is undecodable | Abort with exit 4. |

If every candidate times out the command exits with code 3.

The distinction matters for security: junk that a relay can fabricate without
knowing the code costs the helper a retry, while a wrong confirmation MAC
proves that the candidate is not the host for this code and ends the attempt.

---

## 8. Transport: `iroh` QUIC and the stream-binding token

### 8.1 Endpoint lifecycle

Each peer creates an `iroh` endpoint with a freshly generated Ed25519 node
key that is never written to disk. The endpoint uses the `iroh` *minimal*
configuration: it is **not** published to any public discovery service.
Addresses travel only inside the authenticated envelopes. The peer waits up
to 10 s for the endpoint to learn a relay URL or a direct IP address before
sharing its address; otherwise it shares what it has.

The helper dials the host's address with the protocol's ALPN, `pake-ssh/v2`
or `pake-ssh/v1`. An endpoint only accepts its own ALPN, so peers running
different protocol versions cannot even open a stream.

### 8.2 Stream-binding token

The first data on the QUIC stream is a 32-byte token:

```text
bind_token = HMAC-SHA-256(k_quic_psk, "pake-ssh-stream-bind-v1")
```

The helper sends it; the host compares it in constant time and closes the
connection if it differs (exit 4). This ties the QUIC stream to the handshake
even if the QUIC layer itself were compromised.

### 8.3 TLS policy

| | Protocol v2 | Protocol v1 |
|---|---|---|
| TLS library | rustls with the `aws-lc-rs` provider | rustls with the `ring` provider |
| Key exchange groups offered | `X25519MLKEM768` only | library defaults (`X25519`, P-256, P-384) |
| Protocol versions | TLS 1.3 only | library defaults |
| Cipher suites | TLS 1.3 AES-256-GCM and ChaCha20-Poly1305 first; AES-128-GCM retained | library defaults |

The same configuration is used for the `iroh` QUIC connection, `iroh`'s HTTPS
requests to its relays, and the signaling WebSockets.

*Why the hybrid group.* `X25519MLKEM768` combines a classical X25519 exchange
with an ML-KEM-768 exchange. An attacker must break both to recover the TLS
keys, so it is post-quantum secure while remaining interoperable with servers
that support it. A relay that does not support it is refused.

*Why AES-128-GCM is retained.* QUIC derives the keys of its initial packets
with AES-128-GCM; that is fixed by RFC 9001 and the suite cannot be removed.
The initial packets carry no secret of their own, and in protocol v2 the
payload inside TLS is already protected by the application-layer AEAD.

---

## 9. Application-layer AEAD framing (protocol v2)

`iroh` authenticates nodes with Ed25519 signatures, which a quantum computer
could forge. Protocol v2 therefore does not rely on the QUIC layer for
confidentiality or peer authentication. After the bind token, every byte in
both directions is wrapped in an independent ChaCha20-Poly1305 layer keyed by
the handshake:

```text
frame    = length (4 bytes, big-endian) ‖ ciphertext ‖ tag (16 bytes)
length   = plaintext length + 16          (allowed range 17 … 65,552)
nonce    = 0x00000000 ‖ counter (8 bytes, big-endian)
counter  = 0 for the first frame of a direction, then +1 per frame
aad      = "pake" ‖ length (4 bytes, big-endian)
key      = k_app_c2s for helper → host, k_app_s2c for host → helper
```

Each direction has its own key, so counters never repeat under one key. The
first frame from helper to host is the bind token of
[§8.2](#82-stream-binding-token); from then on frames carry SSH bytes.

On receive, a frame that fails authentication, or whose length is outside the
allowed range, ends the session with an authentication failure (exit 4). A
clean end of stream between frames is a normal end of session.

With this layer, an attacker who could forge a node identity and terminate
the QUIC connection can only relay opaque frames or disrupt the session; the
frames cannot be read or modified without the code.

---

## 10. SSH backends and client hand-off

### 10.1 Backend selection

| `--backend` | Behaviour |
|---|---|
| `auto` (default) | If `--target` accepts a TCP connection within 500 ms, use `system`; otherwise use `builtin`. |
| `system` | Use `--target`. Exit 6 if it is unreachable. |
| `builtin` | Use the built-in server. `--target` is ignored. |

With `--keep-alive` the choice is made again for every session, so a `sshd`
that starts or stops between sessions is picked up.

### 10.2 Built-in server (`builtin`)

A complete SSH server (`russh`) that runs in memory and is connected only to
the authenticated stream. It never opens a TCP port.

* **Host key:** a fresh Ed25519 key generated for each `serve` session and
  discarded afterwards. Its fingerprint and public key are sent to the helper
  inside the authenticated `Msg3` envelope.
* **Authentication:** governed by `--auth-policy` with keys read from
  `--authorized-keys` (default `~/.ssh/authorized_keys`), resolved per
  session. Policy `code` (or `auto` with no usable file): the `none` method
  is accepted and all access control happened in the handshake, other
  methods are rejected. Policy `keys` (or `auto` with a file containing
  ≥1 valid key): the server advertises only the `publickey` method;
  russh verifies the signature over the session blob, and the handler
  then requires the verified key's SHA-256 fingerprint to match an
  authorized entry (the comment field is never compared, it is not on the
  wire). A non-matching helper completes the PAKE layer but gets
  `Permission denied (publickey)`; the code is not replayable because the
  session still requires it. Option prefixes (`from=`, `command=`,
  `no-pty`, …) are tolerated for parsing but not enforced — use the
  `system` backend for per-key restrictions.
* **Channels:** one session channel per connection. Interactive shell with a
  pseudo-terminal (`portable-pty`: PTY on Unix, ConPTY on Windows), window
  resize, and exec of `shell -c <command>` without a terminal.
* **Environment:** only `TERM`, `LANG` and `LC_*` are passed to the shell.
* **Process:** the current user's default login shell (`$SHELL`, falling back
  to `/bin/sh` or `cmd.exe`). The server runs with the privileges of the user
  running `pake-ssh serve`.
* **Algorithms:** protocol v2 restricts the server to the key exchange
  `mlkem768x25519-sha256`, the cipher `chacha20-poly1305@openssh.com` and the
  MACs `hmac-sha2-256-etm@openssh.com` / `hmac-sha2-512-etm@openssh.com`.
  Protocol v1 uses the library defaults.
* **End of session:** a client that closes the transport without sending a
  disconnect message is treated as a normal end of session.

The `sftp` subsystem is not implemented; `ssh` reports "subsystem request
failed".

### 10.3 Client hand-off

`connect` builds a local ingress for `ssh` and bridges it to the QUIC stream
in both directions, finishing each direction when the other ends.

* **Unix socket (default).** `connect` listens on a random Unix socket in the
  temporary directory and runs `ssh` with
  `-o ProxyCommand="pake-ssh proxy --unix <path>"` and destination
  `<user>@pake-ssh-session`. No TCP port is opened. The socket is removed
  when `ssh` connects. This mode requires Unix sockets; on other platforms
  use `--local-port`.
* **Loopback port (`--local-port`).** `connect` listens on `127.0.0.1:<port>`
  and runs `ssh -p <port> <user>@127.0.0.1`. Any local process can connect to
  this port while it is open; the Unix socket is the safer default.
* **`ssh` options.** `--ssh-opt` values are inserted before the destination;
  `--` arguments are appended as the remote command. `ssh` flattens the
  remote command into one string that the remote shell re-parses.
* **Host-key pinning.** If `--strict-host-key` is `accept-new` or `yes` and
  the host advertised a public key, `connect` writes a temporary
  `known_hosts` file containing that key for both destination names and runs
  `ssh` with `StrictHostKeyChecking=yes` and that file. The advertised key is
  validated first: exactly one line of the form `<algorithm> <base64>`. The
  file is deleted when the session ends. With `--strict-host-key no` (the
  default) nothing is recorded and no host key is checked, because the
  tunnel itself is authenticated.
* **Algorithm pinning (protocol v2).** `connect` first runs
  `ssh -Q kex`, `-Q cipher` and `-Q mac` and exits with code 2 unless the
  client lists `mlkem768x25519-sha256`, `chacha20-poly1305@openssh.com` and
  `hmac-sha2-256-etm@openssh.com`. It then adds
  `-o KexAlgorithms=mlkem768x25519-sha256`,
  `-o Ciphers=chacha20-poly1305@openssh.com` and
  `-o MACs=hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com`
  before any `--ssh-opt`, so they take precedence over user options.

The `connect` process exits with the exit status of `ssh`.

---

## 11. Graphical user interface

The GUI is an optional feature (`--features gui`), built with `eframe`/`egui`.
The window is titled `pake-ssh`, 420×520 pixels by default (minimum 380×440).

### 11.1 Behaviour

* **On open** the window immediately starts sharing, with a 180 s code
  lifetime, and moves to a new code after each session.
* **Header:** title, a status light (`Starting`, `Ready`, `Consent pending`,
  `Connected`, `Stopped`), and two tabs: **Share This Computer** and
  **Connect to Peer**.
* **Share tab:**
  * Shows the one-time code in large monospace type with the parts separated
    for reading, the local username, the SSH backend in use, and the time
    remaining.
  * **Copy Code** copies the code to the clipboard; **New Code** discards the
    current code and starts a new one.
  * While a helper awaits consent the tab names the helper and says that the
    dialog must be answered.
  * During a session it shows a connected banner with the elapsed time and a
    **Disconnect / Kill Session** button, which ends the session and
    invalidates the code.
* **Connect tab:** a field for the code, a check box stating that the host
  uses the default post-quantum protocol, and a **Connect** button. Connect
  starts the user's terminal emulator (`$TERMINAL`, `xdg-terminal-exec`, then
  common terminals) running `pake-ssh connect <code>`, adding `--no-pqc` only
  if the box is unticked. The SSH session then runs in that terminal.
* **Consent dialog:** every authenticated helper triggers a modal window,
  **Incoming SSH Session Request**, showing the helper's advertised name and
  operating system with **Allow Shell Access** and **Reject** buttons.
* **Settings** (collapsed section at the bottom of the Share tab): require
  consent (on by default), strict direct P2P without relay fallback,
  post-quantum sharing (on by default), and the SSH backend (`Auto`,
  `System sshd only`, `Built-in only`). **Apply** restarts sharing.

### 11.2 Fixed choices in the GUI

The GUI always uses Nostr signaling with the default public relays, targets
`127.0.0.1:22` for the system backend in `auto` mode, and uses a 180 s code
lifetime. Command-line flags are required to change these. The Connect tab's
protocol choice is stored separately from the Share tab's, so connecting to an
older host never changes how this computer shares.

---

## 12. Not implemented / known limitations

The following are deliberate omissions or current limits of the software.

| Item | Status |
|---|---|
| SFTP subsystem on the built-in backend | Not implemented. File transfer works only through the `system` backend. |
| Embedded terminal in the GUI | Not implemented. The GUI opens an external terminal emulator. |
| ML-DSA SSH host keys | Not possible with the current `russh`/`ssh-key` versions; the built-in server signs with Ed25519. |
| Post-quantum `iroh` node identities | Not offered by `iroh`; mitigated by the application-layer AEAD. |
| Post-quantum Nostr event signatures | Events use secp256k1 with throwaway keys. The signatures are not relied on for security. |
| ProxyCommand mode on platforms without Unix sockets | Not available; use `--local-port`. |
| GUI configuration of relays, signaling mode, TTL or target | Not available; use the CLI. |
| QR-code display of the code | Not implemented. |
| Serving more than one helper per code | Not supported by design: one code, one session. |
| Independent security audit | **Not performed.** The protocol design and its implementation have not been reviewed by a third party. |

---

## 13. Security model and threat analysis

### 13.1 Assumptions

* **In scope:** every relay (Nostr, Wormhole mailbox, `iroh` relay), anyone
  who can observe or modify network traffic between a peer and a relay, and
  anyone who can read the public signaling room.
* **Out of scope:** compromise of either endpoint machine, malicious software
  running as the same user, and the out-of-band channel used to read the code
  to the helper.

### 13.2 Threats and mitigations

| Threat | Mitigation | Residual risk |
|---|---|---|
| A relay reads the handshake | `Msg1` contains only public key-agreement material and a nonce. Addresses, usernames and host metadata are encrypted under `k_sig_aead`. | The relay learns that a session with a given slot exists, its timing, and the message sizes. |
| A relay impersonates the host | It cannot compute `mac_serve` without the code. The helper treats a wrong MAC as final (exit 4). | The relay can deny service by sending junk. |
| A relay impersonates the helper | The host accepts one `Msg2` and verifies `mac_connect` once. | The relay can consume the host's single attempt with junk, forcing a new code. It gains nothing and cannot retry. |
| A relay substitutes the host's public key (`ek` or `x_star`) | The substitution changes the transcript and the shared secret, so the MACs fail. | Denial of service only. |
| A relay tampers with the QUIC connection | The bind token proves the peer completed the handshake. In protocol v2 the application-layer AEAD makes the QUIC layer unnecessary for confidentiality. | Denial of service only. |
| A relay replays or reorders messages | Nonces bind each handshake; duplicates are removed; the helper locks onto one candidate at a time. | — |
| Anyone guesses the code online (protocol v1) | One guess per code on the host. A 3-word code has about 52 bits. | ≈ 2⁻⁵² per code. |
| Anyone guesses the code offline | Protocol v1: the SPAKE2 transcript gives nothing to test against on a classical computer. Protocol v2: testing a guess requires at least 2¹²⁸ work. | See §13.3 for protocol v1. |
| A local process hijacks the client ingress | The default ingress is a Unix socket with a random name, created only while `ssh` is starting. | `--local-port` is reachable by local processes while open. |
| A helper connects without the host's approval | `--require-consent`, and always in the GUI. The host's address is only sent after approval. | The CLI default is to accept. |
| Weak or buggy dependency | The dependency tree is scanned in CI; the release build uses the committed lock file. | A scan finds only known issues. |

### 13.3 Post-quantum analysis

| Primitive | Where used | Post-quantum secure? |
|---|---|---|
| ML-KEM-768 | Protocol v2 key agreement | Yes (lattice based, FIPS 203) |
| HKDF-SHA-256, HMAC-SHA-256 | Key derivation, confirmation MACs | Yes, ≈ 128-bit security against Grover's algorithm |
| ChaCha20-Poly1305 (256-bit key) | Envelopes, application-layer framing | Yes, ≈ 128-bit security |
| `X25519MLKEM768` | TLS in protocol v2 | Yes: the ML-KEM share alone suffices |
| AES-128-GCM | QUIC initial packets; lowest-priority TLS 1.3 suite | Weak on its own (≈ 64-bit against Grover); carries no secret that is not otherwise protected |
| `mlkem768x25519-sha256` + ChaCha20-Poly1305 | SSH transport in protocol v2 | Yes (hybrid key exchange; 256-bit cipher) |
| SPAKE2 on Curve25519 | Protocol v1 key agreement | **No** |
| X25519 / P-256 / P-384 TLS | Protocol v1 transports | **No** |
| Ed25519 | `iroh` node identity; built-in SSH host key | **No** (signature) |
| secp256k1 Schnorr | Nostr event signatures | **No** (signature) |

Protocol v2 is therefore post-quantum secure for **confidentiality** (the
code, the session and the SSH traffic) and for **peer authentication** (the
key-confirmation MACs and the application-layer AEAD). The classical
signatures that remain are not trusted: forging an `iroh` node identity or an
SSH host key does not let an attacker read or alter the session.

Protocol v1 is not post-quantum secure. A quantum computer could break the
SPAKE2 group problem and then test 3-word codes offline, and could break the
TLS key exchanges.

### 13.4 Downgrade resistance

* Protocol v2 is the default on both peers; v1 requires `--no-pqc` on both.
* A peer ignores handshake messages of the other protocol version.
* An `iroh` endpoint accepts only the ALPN of its own protocol version.
* A code with fewer than 10 words is refused in the default mode before any
  network activity.
* A relay, `iroh` relay or `ssh` that cannot negotiate the pinned algorithms
  causes a failure, not a fallback.

---

## 14. Error handling and exit codes

| Code | Meaning | Typical causes |
|---|---|---|
| 0 | Clean end | The session ended; `ssh` exited with 0. |
| 1 | Runtime or I/O error | Relay sockets lost mid-session, `ssh` could not be started or exited non-zero, stream errors. |
| 2 | Usage error | Unknown or missing flag, malformed code, unknown word, too few words, fewer than 10 words without `--no-pqc`, `ssh` lacking the pinned algorithms, mutually exclusive flags. |
| 3 | Signaling failure or timeout | No relay reachable, TTL expired before a helper connected or before the QUIC connection completed, no host answered for the code, all relays lost mid-handshake. |
| 4 | Authentication failure | Wrong code (`mac_connect` or `mac_serve` mismatch), tampered AEAD envelope or application-layer frame, bind-token mismatch, consent rejected, peer payload undecodable. |
| 5 | NAT traversal failure | QUIC connection, accept or stream opening failed, including with `--no-relay`. |
| 6 | Backend unavailable | `--backend system` and `--target` refused the connection. |

For `connect`, the exit code is `pake-ssh`'s own when `pake-ssh` fails, and
`ssh`'s exit status when the session was established and `ssh` terminated.

---

## 15. Timers and constants

| Constant | Value | Used for |
|---|---|---|
| `SIGNALING_READY` | 15 s | Waiting for the first signaling relay. |
| `MSG1_WAIT` | 45 s | Helper: maximum time collecting host candidates. |
| `MSG1_COLLECT_GRACE` | 2 s | Helper: extra collection time after the first candidate. |
| `MSG3_WAIT` | 20 s | Helper: waiting for the host's reply per candidate. |
| `MAX_ATTEMPTS` | 3 | Helper: candidates tried before giving up. |
| `INGRESS_ACCEPT_TIMEOUT` | 30 s | Waiting for `ssh` to connect to the ingress. |
| `DIAL_ATTEMPT_TIMEOUT` | 15 s | Helper: per-attempt budget for the QUIC dial. |
| `DIAL_ATTEMPTS` | 3 | Helper: QUIC dial attempts; each timed-out attempt continues `iroh`'s path discovery. |
| `ADDR_READY_TIMEOUT` | 10 s | Waiting for the `iroh` endpoint to learn a shareable path (relay URL, or a direct IP with `--no-relay`); exceeded ⇒ error, the address would be undialable. |
| Default TTL | 180 s | Lifetime of an unclaimed code. |
| Nostr relay connect budget | 20 s | Per relay. |
| Signaling publish acknowledgement | 8 s | Per publish. |
| Wormhole connect timeout | 15 s | Mailbox connection. |
| `REANNOUNCE_INTERVAL` | 5 s | Host: interval between repeated announcements on Nostr relays. |
| Code lifetime in the GUI | 180 s | Fixed. |

---

## 16. Testing and verification

### 16.1 Automated tests

* **Unit tests** cover the code format and entropy, the wordlist, both key
  schedules and confirmation MACs (including wrong-code and tamper cases),
  message decoding and size validation, host-key line validation, the AEAD
  framing (round trip, large payloads, tampering, direction separation), the
  TLS provider policy, room tags and exit codes.
* **End-to-end tests** run two full peers in one process over an in-memory
  signaling mock and loopback `iroh`, with no network access:
  * a complete session in protocol v1 and one in protocol v2, with a scripted
    client and an echo server as the SSH target;
  * a wrong code, which must end with exit 4 on the host;
  * the built-in server driven by an unmodified OpenSSH client, with and
    without a forced pseudo-terminal, and with host-key pinning;
  * refusal of a short code and of an `ssh` without the pinned algorithms
    before any network activity.

### 16.2 Manual verification performed

During development the release binaries were run against the public
infrastructure: complete sessions over the public Nostr relays in both
protocol versions, and over the public Magic Wormhole mailbox, each with the
built-in SSH server. These checks show that the software interoperates with the relays
as deployed at that time; they are not a substitute for an audit.

---

## 17. Build, continuous integration and releases

### 17.1 Building

```bash
cargo build --locked --release                 # command-line build
cargo build --locked --release --features gui  # with the GUI
cargo test --locked --features gui             # unit and end-to-end tests
```

The minimum supported Rust version is declared in `Cargo.toml`. The GUI needs
the platform's native windowing libraries on Linux (X11/Wayland development
packages). A C compiler and `cmake` are required because several dependencies
include native code.

### 17.2 Continuous integration (`.github/workflows/ci.yml`)

| Job | Runs | Checks |
|---|---|---|
| `test` | Ubuntu | `cargo fmt --check`, tests with and without the `gui` feature, clippy on all targets with warnings denied. |
| `security-scan` | Ubuntu | `safe-anything` over the repository and the locked dependencies; the job fails on any high or critical finding and uploads a SARIF report. |
| `build` | Ubuntu, macOS, Windows | Release builds with and without the GUI; a smoke test of the CLI's `--version` and help output. |

The workflow runs on pushes to `main` and on pull requests, with read-only
permissions except for uploading the scan report. Tests run on Ubuntu only;
the other systems are build-checked.

### 17.3 Releases (`.github/workflows/release.yml`)

Pushing a tag of the form `v<version>` builds and publishes:

| Platform | CLI artifact | GUI artifact |
|---|---|---|
| Linux x86_64, aarch64 | static `musl` build, `.tar.gz` | `gnu` build, `.tar.gz` |
| macOS | universal binary, `.tar.gz` | universal binary, `.tar.gz` |
| Windows x86_64 | `.zip` | `.zip` |

The workflow has write permission for release contents only when it runs for
a tag.

---

## 18. Source layout

```text
Cargo.toml, Cargo.lock        dependencies and release profile
src/main.rs                   binary entry point, CLI dispatch
src/cli.rs                    command-line definitions
src/lib.rs                    library root
src/code.rs                   one-time code
src/wordlist.rs               EFF long wordlist
src/wordlists/eff_large_wordlist.txt
src/protocol.rs               handshake messages, peer payload, decoding
src/crypto.rs                 key schedules, MACs, envelopes, bind token
src/pqc.rs                    strict TLS configuration for protocol v2
src/framing.rs                application-layer AEAD framing
src/transport.rs              iroh endpoint
src/session.rs                serve/connect orchestration and bridging
src/backend.rs                SSH backend selection
src/builtin.rs                built-in russh server
src/proxy.rs                  ProxyCommand helper
src/signaling/mod.rs          signaling trait, room tags, hybrid adapter
src/signaling/nostr.rs        Nostr adapter
src/signaling/wormhole.rs     Magic Wormhole adapter
src/signaling/mock.rs         in-memory adapter for tests
src/gui.rs                    QuickSupport GUI (feature `gui`)
src/error.rs                  error types and exit codes
tests/e2e.rs                  end-to-end tests
.github/workflows/            CI and release workflows
```

The EFF long wordlist is published by the Electronic Frontier Foundation for
generating diceware-style passphrases and is embedded unmodified apart from
the removal of the dice-roll prefixes.
