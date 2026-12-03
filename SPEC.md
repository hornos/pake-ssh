# Technical Specification: `pake-ssh`

**Version:** 1.2.0  
**Status:** Draft  
**Target Deliverable:** Single static binary (`pake-ssh`) with dual CLI & TeamViewer QuickSupport-style native GUI modes for Linux, macOS, and Windows  

---

## 1. Executive Summary & Goals

`pake-ssh` is a zero-installation, single-binary tool that establishes an **ad-hoc, peer-to-peer (P2P) SSH session** between two machines—both potentially behind NAT or stateful firewalls—authenticated via a **one-time code** (10 words with a post-quantum ML-KEM handshake by default; a 3-word PAKE code with `--no-pqc`) over **untrusted public signaling relays** and **`iroh` QUIC NAT traversal**.

To match the zero-friction user experience of **TeamViewer QuickSupport**, `pake-ssh` ships as a **single standalone executable** that launches directly into a minimalist native GUI when double-clicked (requiring no terminal literacy, installation, or admin rights for the person sharing access), while preserving full headless CLI ergonomics for power users and automation.

### 1.1 Core User Flow (QuickSupport GUI & CLI)
1. **Host (Double-Click GUI or `pake-ssh serve`):**
   * The remote user downloads and double-clicks `pake-ssh` (no installer, no UAC/root elevation required unless starting a local SSH daemon).
   * A compact, single-window **"Share Access"** card immediately appears, connects to public signaling relays, displays a large, high-contrast one-time 3-word PAKE code (e.g., `7-amber-falcon-velvet`) with a one-click **Copy** button, and shows live connection status (`Ready — Waiting for helper...`).
   * **Zero-`sshd` Built-In Fallback:** If the host OS does not have a local `sshd` daemon running (common on Windows Home or locked-down macOS/desktop machines), `pake-ssh` transparently spins up an embedded, in-memory SSH server (`russh`) scoped strictly to that single ephemeral PAKE session.
2. **Client (`Connect` Tab or `pake-ssh connect`):**
   * The helper enters `7-amber-falcon-velvet` into the **"Connect to Remote"** field (or runs `pake-ssh connect 7-amber-falcon-velvet` in a terminal) and clicks **Connect**.
3. **Hardened PAKE & `iroh` Handshake:**
   * Both peers perform a **SPAKE2** cryptographic handshake over the public signaling channel with strict single-attempt enforcement, then exchange `ChaCha20-Poly1305`-encrypted `iroh` `EndpointAddr` descriptors.
4. **P2P QUIC Hole-Punching & Instant Terminal:**
   * `iroh` punches a direct P2P QUIC connection across both NATs (falling back seamlessly to an encrypted `iroh` relay if dual symmetric NAT blocks direct UDP).
   * In GUI mode, an integrated terminal emulator window (or the user's preferred native terminal running `ssh`) opens immediately upon connection; in CLI mode, the system `ssh` client is spawned directly over IPC.

### 1.2 Design Principles
* **TeamViewer QuickSupport Simplicity:** Double-click to run, zero installation, single compact window, large readable session code, one-click copy, explicit session consent prompt, and visible red **"Disconnect / Kill Session"** banner while active.
* **Built-In Ephemeral SSH Server (`russh`) + System `sshd` Support:** Works out-of-the-box even on machines where OpenSSH Server is disabled or unconfigured, while seamlessly bridging to `127.0.0.1:22` when a local `sshd` is present.
* **Zero Infrastructure to Host:** Relies on decentralized public signaling relays (Nostr ephemeral events and/or Magic Wormhole mailbox) and `iroh` public relays—requiring zero self-hosted servers to get started while remaining configurable for private relays.
* **Untrusted-Relay Security Model:** Public signaling and transit relays are treated as actively adversarial. They never learn the PAKE secret, `iroh` Node IDs, or plaintext SSH traffic, and cannot perform offline brute-force attacks or practical online MITM guesses.
* **Single Static Binary:** Zero runtime dependencies (no Python, Node, WebView2 installer requirements, or external shared libraries). Distributed as a standalone statically linked executable (`< 22 MB`).

---

## 2. TeamViewer QuickSupport-Style GUI Specification

### 2.1 Launch Behavior (Auto-Detect GUI vs. CLI)
* **No CLI arguments (`pake-ssh` double-clicked from file manager / desktop):** Launches directly into the compact native GUI (`420 × 520 px`, non-bloated single window).
* **Any CLI subcommand (`pake-ssh serve`, `pake-ssh connect`, `pake-ssh proxy`, `--help`, `--version`):** Runs strictly in headless CLI mode without initializing a display server (safe over SSH or headless Linux servers).

### 2.2 Window Layout & User Experience

```text
+--------------------------------------------------+
|  pake-ssh                         [● Ready]  [⚙] |
+--------------------------------------------------+
|                                                  |
|   [  Share This Computer  ]  [ Connect to Peer ] |
|  ----------------------------------------------  |
|                                                  |
|   Give this one-time code to your helper:        |
|                                                  |
|   +------------------------------------------+   |
|   |                                          |   |
|   |       7 - amber - falcon - velvet        |   |
|   |                                          |   |
|   |     [ 📋 Copy Code ]   [ ↻ New Code ]    |   |
|   +------------------------------------------+   |
|                                                  |
|   User Account:  alice (auto-detected)           |
|   SSH Backend:   Built-in Ephemeral SSH (Ready)  |
|   Expires in:    02:48  [ + Extend ]             |
|                                                  |
|   ● Waiting for incoming connection...           |
|                                                  |
|  +--------------------------------------------+  |
|  |         [ ✕  Disconnect / Close ]          |  |
|  +--------------------------------------------+  |
+--------------------------------------------------+
```

### 2.3 QuickSupport UX Details & Safety Controls
1. **Immediate Code Generation on Open:**
   * Like TeamViewer QuickSupport, the user does **not** need to configure ports, IPs, keys, or firewall rules. Opening the app immediately registers a slot and displays the 3-word PAKE code.
2. **One-Click Copy & Shareable Command:**
   * **Copy Code:** Copies `7-amber-falcon-velvet` to the clipboard with a visual checkmark (`Copied!`).
   * **Copy CLI Command (secondary link):** Copies `pake-ssh connect 7-amber-falcon-velvet` for helpers connecting from a terminal.
3. **Explicit Incoming Connection Consent Dialog (Configurable):**
   * When a remote peer completes the SPAKE2 handshake, the host GUI displays a clear modal prompt before forwarding shell I/O (can be disabled via `--auto-accept` for unattended kiosk/CLI use):
     > **Incoming SSH Session Request**  
     > A helper has authenticated with your one-time PAKE code.  
     > Connection type: **Direct P2P (Encrypted QUIC)**  
     > `[ Allow Shell Access ]`   `[ Reject ]`
4. **Active Session Indicator & Panic Kill Switch:**
   * While a session is active, the window header turns amber/green with a live timer (`Connected — 00:04:12 • Direct P2P`), shows bytes transferred, and highlights a prominent **Disconnect Session** button that immediately tears down the QUIC connection and invalidates the PAKE code.
5. **Connect Tab (`Connect to Peer`):**
   * Contains a single large text input (`Enter 3-word code, e.g. 7-amber-falcon-velvet`), optional username override (defaults to the host's advertised user), and a primary **Connect** button.
   * Upon connecting, opens either an embedded GPU-accelerated terminal tab (`alacritty_terminal` + `egui`) inside the app or launches the user's native OS terminal (`Terminal.app`, `Windows Terminal`, `xdg-terminal-exec` / `$TERMINAL`) attached to the authenticated session.
6. **Lightweight Settings Drawer (`⚙`):**
   * Hidden behind a gear icon to keep the main screen clutter-free:
     * Signaling Mode (`Public Nostr Relays`, `Magic Wormhole`, `Hybrid`, or `Custom Relay URL`)
     * SSH Backend (`Auto: System sshd if running, else Built-in Ephemeral SSH`, `Built-in Only`, `System sshd Only`)
     * NAT Policy (`Allow Encrypted Relay Fallback` vs. `Strict Direct P2P Only`)
     * Require Explicit Consent Prompt (`On` by default in GUI)

---

## 3. System Architecture

```text
+-----------------------+                                     +-----------------------+
|   Target Host (NAT)   |                                     |  Client Machine (NAT) |
|                       |                                     |                       |
|  +-----------------+  |                                     |  +-----------------+  |
|  | System sshd OR  |  |                                     |  | Native Terminal |  |
|  | Built-in russh  |  |                                     |  | / Embedded Term |  |
|  | Ephemeral SSHD  |  |                                     |  | / Stock `ssh`   |  |
|  +--------+--------+  |                                     |  +--------+--------+  |
|           ^           |                                     |           ^           |
|           | Stream    |                                     |           | IPC/PTY   |
|           v           |                                     |           v           |
|  +-----------------+  |     3. Direct P2P QUIC (or Encrypted|  +-----------------+  |
|  | pake-ssh Host   |<-+======== iroh Relay Fallback) =======+->| pake-ssh Client |  |
|  | (GUI / CLI)     |  |     (Mutual Auth bound to PAKE PSK) |  | (GUI / CLI)     |  |
|  +--------+--------+  |                                     |  +--------+--------+  |
+-----------|-----------+                                     +-----------|-----------+
            |                                                             |
            | 1. Publish SPAKE2 X* + Encrypted EndpointAddr               |
            |    (Hashed Slot Tag, No Secret Words in Metadata)           |
            +--------------------+                   +--------------------+
                                 |                   |
                                 v                   v
                      +---------------------------------+
                      | Public Signaling Relays         |
                      | - Nostr Relays (wss://..., multi|
                      |   relay redundancy, Kind 25050) |
                      | - Magic Wormhole Mailbox (opt.) |
                      +---------------------------------+
```

### 3.1 Components
1. **`pake-ssh` Unified Binary:**
   * **GUI Frontend (`eframe` / `egui`):** Pure-Rust, immediate-mode GPU/software-rendered UI with zero external WebView or GTK/Qt runtime dependencies—ensuring identical look and instant startup (`< 100ms`) on Windows, macOS, and Linux (Wayland/X11).
   * **Embedded Ephemeral SSH Server (`russh`):** Runs in-process when no local `sshd` is listening on `127.0.0.1:22` (or when selected), authenticating the incoming `iroh` stream directly via the PAKE-derived session token and spawning the current user's default login shell (`$SHELL` on Unix, `powershell.exe` / `cmd.exe` on Windows) with full PTY support.
   * **Signaling & P2P Engine:** Manages 3-word PAKE generation, SPAKE2 cryptography, multi-relay signaling adapters, and `iroh` P2P endpoint lifecycle.
2. **Public Signaling Layer (Pluggable Multi-Relay):**
   * **Primary (`nostr`):** Publishes and subscribes to ephemeral Nostr events (`kind: 25050`) across 2–3 redundant public TLS WebSocket relays (`wss://relay.damus.io`, `wss://nos.lol`, `wss://relay.snort.social`) keyed by a hashed slot tag (`#t`).
   * **Secondary (`wormhole`):** Compatible with Magic Wormhole Mailbox WebSocket servers (`pake-ssh.dev/v1`) using numeric nameplate allocation.
3. **`iroh` NAT Traversal & Encrypted Relay Layer:**
   * Handles STUN/UDP hole-punching, QUIC multiplexing, path migration, and end-to-end TLS 1.3 encrypted fallback via `iroh` relays when dual symmetric NAT prevents direct UDP packets.

---

## 4. CLI Specification (Power-User & Scripted Parity)

### 4.1 `pake-ssh` (Default GUI Launch)
```bash
pake-ssh [--gui] [--tab <share|connect>] [--code <PAKE_CODE>]
```
* Launching with no flags opens the GUI on the **Share This Computer** tab.
* Launching with `--code 7-amber-falcon-velvet` opens the GUI pre-filled on the **Connect to Peer** tab ready to connect (useful for custom URI scheme handlers `pake-ssh://7-amber-falcon-velvet`).

### 4.2 `pake-ssh serve`
Starts a headless host listener that bridges an incoming authenticated `iroh` P2P stream to either system `sshd` or the built-in ephemeral `russh` server.

```bash
pake-ssh serve [OPTIONS]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--backend <MODE>` | `auto` | `auto` (use `127.0.0.1:22` if open, else built-in `russh`), `system`, or `builtin`. |
| `--target <ADDR:PORT>` | `127.0.0.1:22` | Local SSH server endpoint when using `system` backend. |
| `--words <N>` | `10` (`3` with `--no-pqc`) | Number of EFF Longlist words appended to the slot ID (minimum `3`; `~38.8` bits at 3 words, `~142` bits at 10 words). Maximum `12`. Values below `10` require `--no-pqc`. |
| `--ttl <SECONDS>` | `180` | Maximum lifetime of the unclaimed PAKE code before automatic teardown. |
| `--signaling <MODE>` | `nostr` | Signaling backend: `nostr`, `wormhole`, or `hybrid`. |
| `--relay <URL>` | Built-in public list | Custom signaling relay URL(s); repeatable for multi-relay redundancy. |
| `--iroh-relay <URL>` | `iroh` default relays | Custom `iroh` relay URL for symmetric NAT fallback. |
| `--no-relay` | `false` | Require direct P2P UDP hole-punching; fail if `iroh` cannot establish a direct path. |
| `--keep-alive` | `false` | Remain running after session disconnect (generates a fresh slot and code per session). |
| `--no-pqc` | `false` | Opt out of the post-quantum default to protocol v1 (classical SPAKE2, 3-word code, default TLS groups). **Not quantum-safe.** Without it, protocol v2 (§5.4) is used: ML-KEM-768 + a ≥10-word code, hybrid ML-KEM TLS on every transport, app-layer AEAD over QUIC, ML-KEM-pinned SSH key exchange. Fails closed. |
| `--json` | `false` | Emit machine-readable JSON events (`{"event":"ready","code":"7-amber-falcon-velvet","user":"alice"}`). |

### 4.3 `pake-ssh connect`
Connects to a waiting `serve` instance using the 3-word PAKE code, establishes the P2P `iroh` tunnel, and execs `ssh`.

```bash
pake-ssh connect <PAKE_CODE> [OPTIONS] [-- <SSH_ARGS>...]
```

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--signaling <MODE>` | `nostr` | Must match `serve` (`nostr`, `wormhole`, or `hybrid`). |
| `--relay <URL>` | Built-in public list | Custom signaling relay URL(s); repeatable. |
| `--iroh-relay <URL>` | `iroh` default relays | Custom `iroh` relay URL if `serve` uses a private `iroh` relay. |
| `--no-relay` | `false` | Disallow `iroh` relay fallback; fail if direct P2P hole-punching fails. |
| `--ssh-bin <PATH>` | `ssh` | Path to the OpenSSH client binary to invoke. |
| `--local-port <PORT>` | `0` (disabled) | Bind a local TCP loopback port instead of `ProxyCommand` IPC mode. |
| `--strict-host-key` | `no` (ephemeral) | Host key checking policy passed to `ssh` (`accept-new`, `yes`, or `no`). |
| `--no-pqc` | `false` | Protocol v1 client (classical). Requires a ≥10-word code otherwise and must match `serve`'s mode. |

### 4.4 Exit Codes
* `0`: Clean session termination.
* `1`: General runtime or I/O error.
* `2`: Invalid CLI arguments or malformed PAKE code (e.g., fewer than 3 words; fewer than 10 words unless `--no-pqc` is set).
* `3`: Signaling relay connection failure or timeout (`--ttl` expired).
* `4`: PAKE authentication failed (wrong code, key confirmation mismatch, or user rejected consent prompt).
* `5`: `iroh` NAT traversal failed (and `--no-relay` was set or relay was unreachable).
* `6`: Local target (`127.0.0.1:22`) refused connection when `--backend system` was explicitly forced.

---

## 5. Hardened PAKE & Public Signaling Protocol

### 5.1 One-Time Code Format & Entropy

> **Default:** the post-quantum protocol v2 (§5.4) with a 10-word code is
> used unless `--no-pqc` is passed. §5.1–§5.3 describe the code format and
> the classical v1 handshake that `--no-pqc` selects.

```text
<slot_id>-<word_1>-<word_2>-<word_3>[-<word_n>]
```
* **`slot_id`:**
  * In `nostr` mode: A CSPRNG-chosen 4-digit integer (`1000`–`9999`) checked for collision on the relay before advertising.
  * In `wormhole` mode: A dynamically allocated integer nameplate (`1`–`9999`) assigned by the mailbox server.
* **`word_1..word_3`:** Drawn uniformly at random from the **EFF Long Wordlist (7,776 words)** using OS CSPRNG (`getrandom`).
  * **Entropy calculation:** $\log_2(7776^3) pprox 38.77$ bits ($4.70 	imes 10^{11}$ possible combinations).
  * **Why 3 words are mandatory on public relays:** Public Nostr relays allow arbitrary subscribers to observe a room tag and submit an active online guess. With 3 words and strict client-side 1-attempt bailout, an active attacker (even the relay operator) has only a $2.1 	imes 10^{-12}$ probability of guessing the code before the session aborts and invalidates.

### 5.2 Metadata Privacy & Room Addressing
The secret words are **never** transmitted or hashed into relay tags/topics:
* **Nostr Room Tag (`#t`):**
  ```text
  room_tag = hex(SHA256("pake-ssh:nostr-room:v1:" || slot_id || ":" || time_bucket_10m))
  ```
  * `time_bucket_10m` (`floor(unix_timestamp / 600)`) scopes tags to a 10-minute window (peers check current and adjacent buckets to tolerate clock skew) so slot numbers can be safely reused without historical collisions.
  * Ephemeral Nostr events (`kind: 25050`) are signed with throwaway per-session secp256k1 keys so no persistent identity is leaked to relays.
* **Wormhole Mailbox AppID:**
  * Uses `appid = "pake-ssh.dev/v1"` and claims numeric nameplate `slot_id`; only SPAKE2 blinded points and encrypted payloads traverse the mailbox.

### 5.3 SPAKE2 Handshake & Key Schedule (RFC 9382)
1. **Initiation (`serve`):**
   * Generates a random 128-bit `serve_nonce` and ephemeral SPAKE2 scalar $x$, computing blinded element $X^* = g^x \cdot M^{H(P)}$ over **Ristretto255**, where $P = 	ext{UTF8}(	ext{lowercase}(	ext{trim}(	ext{pake\_code})))$.
   * Publishes `Msg1 = { role: "serve", serve_nonce, X_star }` to the signaling channel.
2. **Response (`connect`):**
   * Subscribes to `room_tag` (or claims `slot_id`), receives `Msg1`, and immediately locks onto that single `serve_nonce` (ignoring any subsequent `Msg1` replays or floods).
   * Generates a random 128-bit `connect_nonce` and ephemeral scalar $y$, computing $Y^* = g^y \cdot N^{H(P)}$ and shared SPAKE2 secret $K$.
   * Derives session keys via **HKDF-SHA256** (`salt = serve_nonce || connect_nonce`, `ikm = K || transcript_hash`):
     * `k_confirm_connect` (32B): Key confirmation MAC from `connect` to `serve`.
     * `k_confirm_serve` (32B): Key confirmation MAC from `serve` to `connect`.
     * `k_sig_aead` (32B): Symmetric key encrypting `iroh` `EndpointAddr` and host metadata (`username`, `os`, `backend`).
     * `k_quic_psk` (32B): Pre-shared secret binding the `iroh` QUIC session to the PAKE exchange.
   * Encrypts `connect`'s `iroh` `EndpointAddr` using `ChaCha20-Poly1305(k_sig_aead)` and publishes `Msg2 = { role: "connect", connect_nonce, Y_star, mac_connect, enc_addr_connect }`.
3. **Verification & Server Reply (`serve`):**
   * `serve` processes **at most one** `Msg2` candidate.
   * Derives $K$ and verifies `mac_connect` in constant time.
   * **Single-Attempt Hard Bailout:** If `mac_connect` verification fails, `serve` immediately aborts with Exit Code `4` (or rotates to a brand-new `slot_id` + 3-word code in GUI mode / `--keep-alive`)—preventing online brute-force retries on the same code.
   * If valid, `serve` decrypts `enc_addr_connect`, encrypts its `iroh` `EndpointAddr` + host metadata (`username`, `host_key_fp`, `backend`) under `k_sig_aead`, and publishes `Msg3 = { role: "serve", mac_serve, enc_payload_serve }`.
4. **Client Confirmation (`connect`):**
   * Verifies `mac_serve`, decrypts `enc_payload_serve` (auto-populating the remote `username` so the GUI user doesn't even have to type `user@`), and closes all public signaling relay WebSockets immediately.

### 5.4 Post-Quantum Mode (Protocol v2 — the default; `--no-pqc` opts out)

SPAKE2 over an elliptic curve is **not** post-quantum: Shor's algorithm
solves the group problem, after which the ~38.8-bit 3-word code can be
recovered offline. No audited PAKE that is post-quantum safe for a
low-entropy human code exists today, so v2 replaces the PAKE with a
**PSK-authenticated KEM** and raises the code entropy:

* **Code:** at least **10 EFF words** (≥128 bits; `serve` defaults to 10,
  `--no-pqc` to 3). The code string is expanded into a 256-bit PSK with
  `HKDF-SHA256`. A shorter code is a usage error (exit 2) and is rejected
  before any network activity.
* **Handshake** — same three-message shape, distinguished by `v: 2`:
  1. `serve` generates an **ML-KEM-768** key pair and publishes
     `Msg1 = { v: 2, role: "serve", serve_nonce, ek }`.
  2. `connect` encapsulates to `ek`, derives the keys and publishes
     `Msg2 = { v: 2, role: "connect", connect_nonce, ct, mac_connect, enc_addr_connect }`.
  3. `serve` decapsulates `ct`, verifies `mac_connect`, and replies with
     `Msg3 = { v: 2, role: "serve", mac_serve, enc_payload_serve }`.
* **Key schedule:**
  `psk = HKDF(code)`; `transcript = SHA-256(v2-label ‖ serve_nonce ‖ ek ‖ connect_nonce ‖ ct)`;
  `ikm = psk ‖ ML-KEM shared secret ‖ transcript`; `salt = serve_nonce ‖ connect_nonce`.
  HKDF-SHA256 expands six 256-bit keys with `v2` labels:
  `k_confirm_connect`, `k_confirm_serve`, `k_sig_aead`, `k_quic_psk`,
  `k_app_c2s`, `k_app_s2c`. The single-attempt bailout (exit 4) is unchanged.
* **Transport policy (fails closed):**
  * `iroh` QUIC, `iroh` relays and the signaling WebSockets use rustls with
    the **hybrid `X25519MLKEM768`** key-exchange group and TLS 1.3 only.
    AES-128-GCM stays listed because QUIC requires it for initial packets;
    AES-256-GCM and ChaCha20-Poly1305 are preferred.
  * The QUIC stream advertises the `pake-ssh/v2` ALPN, so a v1 peer cannot
    connect to a v2 endpoint.
  * Every byte after the handshake is wrapped in an independent
    **app-layer ChaCha20-Poly1305** layer (`u32 len ‖ ciphertext`, per-direction
    keys, 64-bit counters) keyed by `k_app_c2s` / `k_app_s2c`. The stream-binding
    token is its first frame. This removes the Ed25519 `iroh` node identity from
    the trust path: a relay that could forge it still sees only ciphertext.
  * The inner SSH key exchange is pinned to `mlkem768x25519-sha256` with
    `chacha20-poly1305@openssh.com` and HMAC-SHA2, both for the system `ssh`
    client (which must support them) and for the built-in `russh` server.

**Honest limits.** Signature schemes that are still classical in v2:
`iroh` node identity (Ed25519), Nostr event signatures (secp256k1, ephemeral),
and the built-in SSH host key (Ed25519 — `russh`/`ssh-key` have no ML-DSA
yet). None of them is a trust anchor in v2: authentication rests on the
ML-KEM + PSK key confirmation and the app-layer AEAD, and confidentiality
rests on ML-KEM plus 256-bit symmetric primitives (~128-bit security against
Grover). Protocol v1 (`--no-pqc`) remains quantum-vulnerable and is kept only for
compatibility with peers that cannot run v2; it is never selected implicitly.

---

## 6. `iroh` NAT Traversal, Built-In SSHD & Hand-Off

### 6.1 `iroh` P2P QUIC & Encrypted Relay Fallback
1. **Ephemeral `iroh` Endpoint:** Both peers generate a fresh, throwaway Ed25519 `SecretKey` per session—never writing long-term node keys to disk.
2. **Cryptographic Stream Binding:** `EndpointAddr` descriptors are exchanged inside `ChaCha20-Poly1305(k_sig_aead)` envelopes, and the first 32 bytes over the QUIC stream must match `HMAC-SHA256(k_quic_psk, "pake-ssh-stream-bind-v1")`.
3. **Hole-Punching & Relay Migration:** `iroh` probes direct LAN and STUN reflexive UDP paths simultaneously while bootstrapping over its TLS 1.3 encrypted relay, transparently migrating to direct P2P UDP as soon as hole-punching succeeds or staying on the encrypted relay if dual symmetric NAT blocks UDP.

### 6.2 Zero-Config Host Backend (`auto` Mode)
To achieve true TeamViewer QuickSupport plug-and-play on desktops where `sshd` is not installed or running:
1. `pake-ssh` checks whether TCP `127.0.0.1:22` is accepting connections.
2. **If `127.0.0.1:22` is open (`system`):** Bridges the authenticated `iroh` stream directly to local `sshd`.
3. **If `127.0.0.1:22` is closed (`builtin`):** Starts an in-memory `russh` server bound only to the `iroh` stream (never listening on any TCP port), generates an ephemeral Ed25519 host key in RAM, accepts authentication via a one-time token derived from `k_quic_psk`, and spawns the current logged-in user's shell with full PTY resizing (`SIGWINCH` / ConPTY on Windows) and `sftp` subsystem support.

### 6.3 Client Terminal Hand-Off
* **GUI Client Mode:**
  * Opens a clean terminal window immediately upon connection (using built-in `egui` + `alacritty_terminal` PTY widget so Windows/macOS/Linux users get a full color xterm-256color terminal without needing external terminal configuration, plus a toolbar button for **Send File (`scp`/`sftp`)**).
* **CLI Client Mode (`pake-ssh connect`):**
  * Creates an OS-native connected socket pair (`socketpair` on Unix, named pipe on Windows) and spawns the local `ssh` binary via `-o ProxyCommand="pake-ssh proxy --ipc <fd>"` with zero listening TCP ports on `127.0.0.1`.

---

## 7. Security Model & Threat Analysis

| Threat | Mitigation |
| :--- | :--- |
| **Malicious / Curious Public Nostr or Wormhole Relay** | Sees only hashed `room_tag` / numeric `slot_id`, SPAKE2 blinded points ($X^*, Y^*$), and `ChaCha20-Poly1305` ciphertext. Cannot see PAKE words, `iroh` `NodeId`s, usernames, LAN IPs, or SSH traffic. |
| **Active MITM Guess by Relay Operator** | 3-word EFF Longlist PAKE code provides `~38.8` bits of entropy ($1 	ext{ in } 4.7 	imes 10^{11}$ per guess), and both peers enforce strict **1-attempt bailout** on MAC failure. |
| **Unauthorized Access on GUI Host** | Explicit on-screen **Allow / Reject** consent modal before shell attachment, live session indicator banner, and one-click **Disconnect** kill switch. |
| **Offline Dictionary Attack** | SPAKE2 over Ristretto255 leaks zero verifiable information about $P$ from intercepted messages $X^*, Y^*$. |
| **Local Port Hijacking** | Neither the built-in `russh` backend nor the `ProxyCommand` client opens a listening TCP socket on `127.0.0.1` by default. |
| **Unconfigured / Missing Host `sshd`** | Built-in in-memory `russh` server works on stock Windows, macOS, and Linux desktops without admin installation or firewall changes. |
| **Cryptographically Relevant Quantum Computer** | The default protocol v2 (§5.4) uses ML-KEM-768 + a ≥128-bit PSK, hybrid ML-KEM TLS and an app-layer AEAD; the remaining classical signatures are not trust anchors. The `--no-pqc` opt-out (v1) is **not** resistant: SPAKE2, X25519 TLS and Ed25519/secp256k1 signatures are all broken. |

---

## 8. Implementation Blueprint

### 8.1 Recommended Rust Crates
* **Native Cross-Platform GUI:** `eframe` + `egui` (pure Rust, single binary, zero WebView/GTK dependencies) + `arboard` (cross-platform clipboard)
* **Embedded Terminal & PTY:** `alacritty_terminal` (client GUI terminal widget) + `portable-pty` (cross-platform Unix PTY & Windows ConPTY)
* **Embedded SSH Server (Fallback):** `russh` + `russh-keys` (in-memory ephemeral SSH2 server + SFTP)
* **CLI & Error Handling:** `clap` (derive), `anyhow`, `thiserror`
* **Async Runtime:** `tokio` (full)
* **PAKE & Symmetric Crypto:** `spake2` (Ristretto255), `hkdf`, `sha2`, `hmac`, `chacha20poly1305`, `subtle`, `rand` (`OsRng`)
* **P2P NAT Traversal & Relay Transport:** `iroh` (`iroh::Endpoint`, `iroh::SecretKey`, `iroh::EndpointAddr`)
* **Public Signaling Adapters:** `tokio-tungstenite` + `rustls`, `k256`, `serde_json`
* **Wordlist:** Embedded EFF Longlist (`7,776` words) via `include_str!("eff_large_wordlist.txt")`

### 8.2 Milestone Plan & Verification Criteria

| Phase | Deliverable | Verification Criteria |
| :--- | :--- | :--- |
| **M1: Hardened 3-Word SPAKE2 & Public Signaling** | Multi-relay Nostr (`kind: 25050`) + Wormhole adapter with 1-attempt bailout | Verified against live public Nostr relays (`wss://relay.damus.io`, `wss://nos.lol`) and `relay.magic-wormhole.io`; 1-char typo triggers immediate Exit Code `4`. |
| **M2: `iroh` QUIC Endpoint & Built-In `russh` Backend** | `iroh` NAT traversal + automatic `system` vs. `builtin` `russh` fallback | Works out-of-the-box on a clean Windows/macOS/Linux machine with no `sshd` installed; direct P2P and dual-CGNAT relay fallback verified. |
| **M3: TeamViewer QuickSupport-Style `egui` GUI** | Single-window Share/Connect GUI, clipboard copy, consent dialog, and embedded terminal | Double-clicking binary opens GUI in `< 100ms`; non-technical user shares code and grants shell access in under 15 seconds. |
| **M4: Static Single-Binary Release Builds** | CI pipeline building standalone executables for Linux (`x86_64`/`aarch64`), macOS (Universal), and Windows | Single self-contained executable (`< 22 MB`) with zero installer or external DLL/shared library dependencies. |
