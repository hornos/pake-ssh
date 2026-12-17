# pake-ssh

Ad-hoc peer-to-peer SSH sessions between two computers, both possibly behind
NAT, authenticated by a one-time code and carried over public relays that are
never trusted.

```text
pake-ssh serve        # on the computer you want to reach
    4321-oatmeal-falcon-velvet-acorn-…   ← 10-word code; read it to your helper

pake-ssh connect <code>        # on the helper's computer
    → opens a normal ssh session, no port forwarding, no account, no server of your own
```

Post-quantum cryptography is the default: the session is keyed with
**ML-KEM-768** and a high-entropy code, every transport is restricted to
**TLS 1.3 with the hybrid `X25519MLKEM768`** key exchange, and an extra
encryption layer protects the data independently of the transport.

> [!IMPORTANT]
> This project has **not** had an independent security audit. It implements
> its own protocol combination. Do not use it as your only line of defence for
> access to sensitive machines, and read [Security](#security) before deciding.

## Contents

- [What it does](#what-it-does)
- [Requirements](#requirements)
- [Install and build](#install-and-build)
- [Quick start](#quick-start)
- [Protocol versions: default and `--no-pqc`](#protocol-versions-default-and---no-pqc)
- [Command-line reference](#command-line-reference)
- [Signaling](#signaling)
- [SSH backends](#ssh-backends)
- [Graphical user interface](#graphical-user-interface)
- [Security](#security)
- [Exit codes](#exit-codes)
- [JSON events](#json-events)
- [Troubleshooting](#troubleshooting)
- [Development](#development)
- [Contributing and security reports](#contributing-and-security-reports)
- [License](#license)

## What it does

`pake-ssh` lets a helper open an SSH session to a host when the only thing
they can exchange is a short message, for example read over the phone.

- **One secret, no setup.** The host prints a one-time code. There are no
  accounts, no keys to install and no configuration files.
- **Works behind NAT.** The peers connect directly over UDP when possible and
  fall back to an encrypted relay when both are behind symmetric NAT.
- **Hosts need nothing installed.** If the host has no SSH server, `pake-ssh`
  runs one in memory for the duration of the session.
- **Helpers keep their own tools.** The helper's SSH session is their normal
  `ssh` client, with their keys, agent and config.
- **Public relays are not trusted.** The relays that introduce the peers see
  neither the code nor the addresses nor any traffic, and cannot impersonate
  either side.
- **Post-quantum by default.** See [Security](#security).
- **Fails closed.** If a required algorithm or relay is unavailable the
  command fails; it never silently falls back to weaker cryptography.

The full protocol, threat model and design rationale are in
[SPEC.md](SPEC.md).

## Requirements

| | Requirement |
|---|---|
| Host | `pake-ssh`. Either a local SSH server or none at all (the built-in server is used). |
| Helper | `pake-ssh` and an **OpenSSH client** (`ssh`). In the default mode it must support `mlkem768x25519-sha256` and `chacha20-poly1305@openssh.com` (OpenSSH 9.9 or later). |
| Network | Outbound access to the public signaling relays and, unless `--no-relay` is used, to the `iroh` relays. No inbound ports. |
| Consent | The helper must be able to authenticate as the host user. With the built-in server no password is asked: possessing the code is sufficient. |

The default mode needs newer software on both sides. If the helper's `ssh` is
too old, use `--no-pqc` on both peers, understanding what that means.

## Install and build

There are no packaged releases yet; build from source.

```bash
git clone <repository-url> pake-ssh
cd pake-ssh

cargo build --locked --release                 # command-line program
cargo build --locked --release --features gui  # also the GUI window

./target/release/pake-ssh --version
```

You need a Rust toolchain at least as new as the `rust-version` in
`Cargo.toml`, a C compiler and `cmake` (several dependencies include native
code). On Linux the GUI additionally needs the X11 and Wayland development
packages. The result is a single executable, about 22 MB without the GUI and
about 40 MB with it.

## Quick start

1. On the host, start sharing:

   ```bash
   pake-ssh serve
   ```

   It prints something like:

   ```text
   pake-ssh 0.1.0 — share this one-time code:

       4321-oatmeal-falcon-velvet-acorn-…

       user: alice   backend: built-in ephemeral SSH (russh)
       expires in 180s
   waiting for incoming connection...
   ```

2. Give the code to your helper by a channel you trust: read it aloud, or
   send it through a messenger.

3. On the helper's computer:

   ```bash
   pake-ssh connect 4321-oatmeal-falcon-velvet-acorn-…
   ```

   An interactive SSH session opens. To run a single command instead, add it
   after `--`:

   ```bash
   pake-ssh connect <code> -- uname -a
   ```

4. When the helper disconnects, the code is invalid. On the host, `serve`
   exits. Use `--keep-alive` to keep sharing with a new code after each
   session.

The code expires after 180 seconds (`--ttl`) if nobody connects.

## Protocol versions: default and `--no-pqc`

| | Default | `--no-pqc` |
|---|---|---|
| Key agreement | ML-KEM-768 combined with a 256-bit key derived from the code | SPAKE2 over Curve25519 |
| Code | 10 words, about 142 bits | 3 words, about 52 bits |
| Signaling and `iroh` TLS | TLS 1.3 only, `X25519MLKEM768` only | library defaults (classical key exchange) |
| Data channel | QUIC plus an independent ChaCha20-Poly1305 layer | QUIC only |
| SSH key exchange | `mlkem768x25519-sha256`, cipher `chacha20-poly1305` | `ssh` defaults |
| Resistant to a quantum computer | Yes, for confidentiality and peer authentication | No |
| Needs on the helper | OpenSSH 9.9 or later | any `ssh` |
| Code length to read aloud | 10 words | 3 words |

`--no-pqc` exists for one purpose: interoperating with a peer or an `ssh`
client that cannot run the default protocol. It must be given on **both**
peers, and it is never selected automatically. A code with fewer than 10
words is rejected unless `--no-pqc` is given.

```bash
pake-ssh serve --no-pqc               # prints a 3-word code
pake-ssh connect <3-word-code> --no-pqc
```

The two modes cannot talk to each other. A helper running the default mode
will not find a host that was started with `--no-pqc`, and the reverse.

## Command-line reference

### `pake-ssh serve`

Share this computer and wait for one helper.

```text
pake-ssh serve [--backend auto|system|builtin] [--target ADDR:PORT] [--words N]
               [--ttl SECONDS] [--signaling nostr|wormhole|hybrid]
               [--relay URL]… [--iroh-relay URL] [--no-relay] [--keep-alive]
               [--json] [--require-consent] [--auto-accept] [--no-pqc]
```

| Option | Default | Description |
|---|---|---|
| `--backend <MODE>` | `auto` | `auto`: use the local `sshd` if it is running, otherwise the built-in server. `system`: only the local `sshd`. `builtin`: only the built-in server. |
| `--target <ADDR:PORT>` | `127.0.0.1:22` | Where the local SSH server listens, for `system` and `auto`. |
| `--words <N>` | `10`, or `3` with `--no-pqc` | Number of words in the code, 3 to 12. |
| `--ttl <SECONDS>` | `180` | How long the code stays valid if nobody connects. |
| `--signaling <MODE>` | `nostr` | How the peers find each other; see [Signaling](#signaling). |
| `--relay <URL>` | public defaults | Signaling relay to use instead of the defaults. Repeatable. |
| `--iroh-relay <URL>` | `iroh` defaults | A private relay for the data connection. |
| `--no-relay` | off | Refuse the relay fallback for the data connection. The session fails unless a direct UDP path is found. |
| `--keep-alive` | off | Keep running after a session and issue a new code. |
| `--json` | off | Print events as JSON on stdout; see [JSON events](#json-events). |
| `--require-consent` | off | Ask before each helper gets access; see [Consent](#consent). |
| `--auto-accept` | off | Do not ask (the default). Cannot be combined with `--require-consent`. |
| `--auth-policy <MODE>` | `auto` | Built-in backend SSH key policy. `auto`: require a key from the authorized_keys file when one is found (`--authorized-keys`, else `~/.ssh/authorized_keys` with ≥1 key); otherwise the code alone suffices. `keys`: require keys, fail at startup without them. `code`: never require keys (original behavior). Ignored by the `system` backend, where sshd authenticates as usual. |
| `--authorized-keys <PATH>` | `~/.ssh/authorized_keys` | The public keys helpers must prove ownership of. Option prefixes (`from=`, `command=`, …) are tolerated but not enforced — use `--backend system` for per-key restrictions. |
| `--no-pqc` | off | Use the classical protocol; see above. |

### `pake-ssh connect <CODE>`

Connect to a host and run `ssh`.

```text
pake-ssh connect <CODE> [--signaling nostr|wormhole|hybrid] [--relay URL]…
                        [--iroh-relay URL] [--no-relay] [--ssh-bin PATH]
                        [--local-port PORT] [--strict-host-key no|accept-new|yes]
                        [--user NAME] [-i FILE]… [--identities-only]
                        [--ssh-opt OPT]… [--no-pqc] [-- <SSH_ARGS>…]
```

| Option | Default | Description |
|---|---|---|
| `--signaling`, `--relay`, `--iroh-relay`, `--no-relay`, `--no-pqc` | | The same as for `serve`, and they must match the host's choices. |
| `--ssh-bin <PATH>` | `ssh` | The SSH client to run. |
| `--local-port <PORT>` | off | Expose the tunnel on `127.0.0.1:<PORT>` instead of a Unix socket. Needed on platforms without Unix sockets. |
| `--strict-host-key <POLICY>` | `no` | `no`, `accept-new` or `yes`. With the latter two, the host key advertised by the built-in server is verified by `ssh`. |
| `--user <NAME>` | the host's user | Log in as a different user. |
| `-i, --identity <FILE>` | agent + defaults | SSH identity file, exactly like `ssh -i`. Repeatable. Key-based login works by default even without this: the local `ssh` offers your agent and `~/.ssh` keys, and the built-in server accepts them when its policy requires keys. |
| `--identities-only` | off | Pass `IdentitiesOnly=yes` to ssh: try only the `-i` files, never the agent. |
| `--ssh-opt <OPT>` | none | An extra option for `ssh`, inserted before the destination. Repeatable. Example: `--ssh-opt=-tt`. |
| `-- <SSH_ARGS>…` | none | The remote command, passed to `ssh` after the destination. |

`connect` exits with the exit status of `ssh`. The code is not
case-sensitive, and words may be separated by `-` or spaces.

### `pake-ssh` with no subcommand

Starts the graphical window if the program was built with the `gui` feature.
`pake-ssh --code <CODE>` opens it on the Connect tab with the code filled in.

### `pake-ssh proxy`

An internal helper that `ssh` runs as its `ProxyCommand`. It is not meant to
be run by hand.

### Consent

By default a host accepts the first helper that proves the code. With
`--require-consent`, the host shows the helper's name and operating system
and must answer `y` before anything is disclosed. Rejecting ends the attempt
with exit code 4.

```text
=== Incoming SSH Session Request ===
A helper has authenticated with your one-time PAKE code.
Connection type: Direct P2P (Encrypted QUIC)

  helper: bob (Ubuntu 24.04)

Allow shell access? [y/N]
```

The name shown is what the helper's computer reports; it is protected against
tampering by the handshake but is not proof of who the person is. The code
itself is the proof.

### SSH key login

With the built-in backend the one-time code is the authenticator. If you
want a second factor at the SSH layer — the same keys you already manage —
put them in an `authorized_keys` file and `pake-ssh serve` picks them up
automatically (`--auth-policy auto` is the default):

```bash
# host
pake-ssh serve                     # uses ~/.ssh/authorized_keys when present
pake-ssh serve --auth-policy keys  # fail closed if there are no keys
```

The ready banner then shows `auth: code + ssh key (N accepted)`. The
helper logs in with ordinary key auth — its ssh agent or `~/.ssh` keys
are offered automatically, or name one explicitly:

```bash
pake-ssh connect <CODE> -i ~/.ssh/id_ed25519_work
```

A helper whose key is not listed completes the PAKE handshake but is
refused by the SSH layer (`Permission denied (publickey)`), so possession
of the code alone is not enough in key mode. The `system` backend always
defers to your real `sshd` and its own key policy. Option prefixes in
`authorized_keys` (`from=`, `command=`, …) are tolerated but not enforced
by the built-in server; use `--backend system` when you need them.

## Signaling

The two computers need to find each other without knowing each other's
address. `pake-ssh` uses public relays for this and treats all of them as
hostile.

| Mode | Relays | Notes |
|---|---|---|
| `nostr` (default) | `wss://relay.damus.io`, `wss://relay.primal.net`, `wss://relay.snort.social` | Uses several relays at once for redundancy. Messages are ephemeral Nostr events signed with a throwaway key. |
| `wormhole` | `wss://relay.magic-wormhole.io/v1` | One Magic Wormhole mailbox. Both peers must use the same server. |
| `hybrid` | both | Publishes on both and uses whichever answers first. |

To use your own relays, pass `--relay <url>` on **both** peers. `wormhole`
accepts a single `--relay`; the other modes accept several.

What a relay learns is limited to: that a session with a certain 4-digit slot
is being set up, when, and roughly how much data is exchanged. It never sees
the code words, the IP addresses of the peers, usernames, or any traffic.

The first digits of the code are the slot. It selects a room on the relay that
is identified only by a hash and recycles every ten minutes, so a slot can be
reused later without collision.

Some public relays pass announcements on to whoever is connected at that
moment without keeping them. The host therefore repeats its announcement every
few seconds until a helper answers or the code expires. Each relay prints a
line on stderr when it connects or proves unavailable, so a failed session
shows which relays were reachable.

## SSH backends

The host side has to terminate the SSH session somewhere.

- **`system`: the local SSH server.** The tunnel is connected to
  `127.0.0.1:22` (or `--target`). Normal SSH authentication applies: the
  helper needs a password or an authorized key.
- **`builtin`: the built-in server.** `pake-ssh` contains a complete SSH
  server that runs in memory, listens on no port, and exists only for the
  session. It starts the host user's shell without asking for a password,
  because the helper has already proven the code. It supports interactive
  shells with terminal resizing and single commands. It does not serve SFTP.
- **`auto` (default):** use `system` if the local server is running,
  otherwise `builtin`.

The built-in server runs with the privileges of the user who started
`pake-ssh serve`. Anyone holding the code can act as that user until the code
is replaced.

## Graphical user interface

Build with the `gui` feature and run the program without arguments.

```bash
cargo build --locked --release --features gui
./target/release/pake-ssh
```

The window has two tabs.

- **Share This Computer** opens by default and starts sharing at once. It
  shows the code in large type with a **Copy Code** button, the user and
  backend in use, and the time remaining. A helper who has authenticated
  triggers an **Allow / Reject** dialog; nothing is disclosed until Allow is
  chosen. During a session a banner shows the elapsed time and a
  **Disconnect / Kill Session** button ends it. The collapsed **Settings**
  section has the consent prompt (on by default), a strict direct-connection
  mode, the post-quantum option (on by default) and the SSH backend.
- **Connect to Peer** takes a code and opens your terminal emulator running
  `pake-ssh connect <code>`. The SSH session runs in that terminal.

The GUI always uses the default public Nostr relays and a three-minute code.
To use other relays, a longer code lifetime or a different SSH target, use the
command line.

## Security

This section states what is protected, against whom, and what is not covered.
The complete analysis is in [SPEC.md, §13](SPEC.md#13-security-model-and-threat-analysis).

### What is protected

| Property | How |
|---|---|
| The code is never exposed to a relay | The handshake sends only public key-agreement material and encrypted payloads. |
| Peers are authenticated | Both sides prove the code with a key-confirmation MAC. A wrong guess ends the attempt. |
| An attacker gets one guess per code | The host accepts exactly one answer per code and then retires it. |
| Addresses and identities stay private | `iroh` addresses, usernames and host details are encrypted under a key derived from the handshake. |
| Traffic is confidential and tamper-proof | QUIC with TLS 1.3, plus in the default mode a second AEAD layer keyed by the handshake. |
| No listening ports | The built-in server listens on nothing. The helper's ingress is a Unix socket with a random name. |
| Optional second factor: SSH key login | With an `authorized_keys` file present (default policy `auto`), the built-in server additionally requires a verified OpenSSH publickey signature from the helper. Possession of the code alone then no longer grants a shell — an attacker needs both. |

### Post-quantum properties of the default mode

| Component | Primitive | Post-quantum secure |
|---|---|---|
| Key agreement | ML-KEM-768 (FIPS 203) with a 256-bit key from the code | Yes |
| Session keys, confirmation MACs | HKDF-SHA-256, HMAC-SHA-256 | Yes |
| Envelopes and data framing | ChaCha20-Poly1305 | Yes |
| Signaling and `iroh` TLS | TLS 1.3, `X25519MLKEM768` | Yes |
| SSH key exchange and cipher | `mlkem768x25519-sha256`, `chacha20-poly1305` | Yes |

The remaining classical pieces are signatures that are **not relied upon**:
`iroh` node identities (Ed25519), Nostr event signatures (secp256k1, with
throwaway keys) and the built-in server's host key (Ed25519). Forging any of
them does not let an attacker read or modify a session, because the peers
authenticate each other through the code and the data is protected by the
extra AEAD layer. The current `russh` and `ssh-key` releases cannot produce
ML-DSA host keys; the design will use them when that becomes possible.

One technical exception: QUIC requires the AES-128-GCM cipher suite for its
initial packets, so that suite remains available. It carries no secret that
is not also protected by the other layers.

### `--no-pqc` is not post-quantum secure

With `--no-pqc`, the key agreement (SPAKE2 on Curve25519), the TLS key
exchanges and all signatures are classical. A computer capable of running
Shor's algorithm on these curves could recover the 3-word code offline and
decrypt recorded traffic. Use this mode only when the alternative is no
connection at all.

### Limits

- **No independent audit.** The protocol design and the implementation have
  not been reviewed by a third party.
- **The code is the whole credential for the built-in server.** Anyone who
  learns it while it is valid can access the host user's account. Read it over
  a channel you trust, and prefer `--require-consent` on hosts you do not
  control physically.
- **Denial of service is always possible.** A relay can block or disrupt a
  session. It cannot learn from it or alter it.
- **Traffic analysis.** A relay learns when a session starts and roughly how
  much data is exchanged.
- **Endpoint compromise is out of scope.** Malware running on either computer
  can read the session.
- **SFTP is not available with the built-in server.** Use the `system`
  backend for file transfers.
- **A clean dependency scan is not proof of safety.** Automated scanning finds
  known problems only.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The session ended normally. |
| 1 | Runtime or I/O error, including a non-zero exit of `ssh`. |
| 2 | Usage error: unknown flag, malformed code, unknown word, fewer than 10 words without `--no-pqc`, or an `ssh` client that lacks the required algorithms. |
| 3 | Signaling problem: no relay reachable, the code expired, or no host answered. |
| 4 | Authentication failure: wrong code, tampered data, or the host rejected the helper. |
| 5 | The peer-to-peer connection could not be established. |
| 6 | `--backend system` was given and the local SSH server is not reachable. |

For `connect`, a session that was established ends with `ssh`'s own exit
status.

## JSON events

`pake-ssh serve --json` prints one object per line on stdout, for scripts and
front ends. Human-readable progress may still appear on stderr.

```json
{"event":"ready","code":"4321-oatmeal-falcon-velvet-acorn-…","user":"alice","backend":"built-in ephemeral SSH (russh)","target":"","expires_in":180,"auth":"code + ssh key (2 accepted)"}
{"event":"connecting","peer_user":"bob","peer_os":"Ubuntu 24.04","peer_backend":""}
{"event":"connected","peer_user":"bob","transport":"p2p-or-relay"}
{"event":"disconnected","duration_secs":412}
{"event":"rotating","note":"generating a fresh slot and code"}
```

| Event | Meaning |
|---|---|
| `ready` | The code is valid; share `code`. `expires_in` is in seconds. |
| `connecting` | A helper proved the code and is awaiting consent, if consent is required. |
| `connected` | The data connection is authenticated and the session has started. `transport` is `direct` with `--no-relay`, otherwise `p2p-or-relay`. |
| `disconnected` | The session ended after `duration_secs`. |
| `rotating` | With `--keep-alive`, a new code follows. |

Consumers should ignore fields they do not know.

## Troubleshooting

| Symptom | Cause and remedy |
|---|---|
| `post-quantum mode needs at least 10 EFF words` | The code is too short for the default mode. Either use a 10-word code from `pake-ssh serve`, or pass `--no-pqc` on both peers. |
| `` `ssh` does not support the post-quantum key exchange …`` | The helper's OpenSSH is older than 9.9. Upgrade it, or use `--no-pqc` on both peers. |
| `no host is advertising this code` (exit 3) | The host is not running, the code expired, the words were mistyped, or the peers share no working relay. Check that `--no-pqc` is used on both sides or on neither, that `--signaling` and `--relay` match, and look for `unavailable` lines on both sides. |
| `signaling relay … unavailable` on stderr | That relay could not be reached, or it does not support the TLS required in the default mode. The session continues on the remaining relays. |
| `key confirmation failed … single-attempt bailout` (exit 4) | Someone answered with a wrong code, or a relay injected data. The code is now invalid; start the host again for a new one. |
| `signaling: …` immediately (exit 3) | No signaling relay could be reached at all. Check the network connection, or use `--relay` with a relay that supports the required TLS. |
| `no path to the host yet …, retrying` on stderr, then success or `connecting to host: timed out` (exit 5) | The QUIC hole punch or relay route was not ready for the first dial; `pake-ssh` retries up to three times. If it still fails, one peer (or both) cannot reach an `iroh` relay: check outbound UDP and TCP/443, try a different network, or have both sides use `--no-relay` on a network with a direct UDP path. |
| `ProxyCommand IPC mode requires Unix sockets` | Your platform has no Unix sockets. Add `--local-port <port>`. |
| `subsystem request failed` for `sftp` | The built-in server does not serve SFTP. Use `--backend system` on the host for file transfer. |
| The session ends with `session I/O error` | The data connection ended unexpectedly, for example because the network changed or a relay reset it. A tampered frame is reported differently, as exit code 4. Start a new session. |

## Development

```bash
cargo test --locked --features gui     # unit and end-to-end tests, no network needed
cargo test --locked                    # the same without the GUI feature
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo fmt --check
cargo build --locked --release
```

The end-to-end tests start two complete peers in one process. They use an
in-memory signaling stand-in and a loopback `iroh` connection, and cover both
protocol versions, a wrong code, the built-in SSH server driven by an
unmodified OpenSSH client, and the refusal cases. No test needs network
access.

```text
src/
  main.rs, cli.rs        command line
  code.rs, wordlist.rs   the one-time code and the EFF wordlist
  protocol.rs            handshake messages
  crypto.rs              key schedules, MACs, encryption envelopes
  pqc.rs, framing.rs     post-quantum TLS policy and data framing
  transport.rs           iroh endpoint
  session.rs             serve and connect
  backend.rs, builtin.rs SSH backend selection and the built-in server
  proxy.rs               ssh ProxyCommand helper
  signaling/             Nostr, Magic Wormhole, hybrid and test adapters
  gui.rs                 the GUI window (optional feature)
tests/e2e.rs             end-to-end tests
```

To work on the protocol, read [SPEC.md](SPEC.md) first; it documents every
message, key label and timer.

### Dependencies and scanning

The dependency tree is scanned on every CI run with
[safe-anything](https://github.com/erkamyaman/safe-anything). The scan checks
the source, configuration and every locked dependency against OSV.dev. Any
high or critical finding fails the build.

At the time of writing the scan reports five **medium** advisories, all of the
form "crate is unmaintained", with no known vulnerability and no patched
release:

| Crate | Pulled in by | In the command-line build? |
|---|---|---|
| `chrono` | `iroh` | Yes |
| `ttf-parser` | the GUI framework (`eframe`) | No, GUI only |
| `zvariant`, `zvariant_derive` | the GUI framework's accessibility support | No, GUI only |
| `zbus_names` | the GUI framework's accessibility support | No, GUI only |

These are left visible rather than suppressed, and will be removed by
updating `iroh` and `egui` when their upstreams replace the crates.

## Contributing and security reports

Contributions are welcome. Please add or update tests for any change to the
protocol, the key schedule or the transport, and keep `cargo test`, clippy and
the formatting check clean.

If you find a vulnerability, please report it privately rather than in a
public issue: use the repository's private vulnerability reporting on GitHub
(Security → Report a vulnerability), or contact the maintainers directly.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or the
[MIT license](LICENSE-MIT), at your option. Unless you explicitly state
otherwise, any contribution submitted for inclusion in the project is
licensed under both licenses as well, without additional terms.

The embedded wordlist is the
[EFF large wordlist](https://www.eff.org/dice), published by the Electronic
Frontier Foundation.
