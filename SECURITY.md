# Security policy

`pake-ssh` opens an SSH session to a computer. A flaw in it can give an
attacker access to that computer, so security reports are taken seriously.

## Scope

This project has **not** had an independent security audit. Its protocol
combines standard primitives in a design of its own, described in
[SPEC.md](SPEC.md#13-security-model-and-threat-analysis). Until it has been
reviewed, do not treat it as your only line of defence for access to
sensitive machines.

In scope for reports:

* anything in this repository that lets a party without the one-time code
  read, modify, inject or terminate a session, or obtain access to a host;
* weaknesses in the handshake, the key schedule, the transport configuration
  or the built-in SSH server;
* leaked credentials in the repository or its history.

Out of scope:

* compromise of either endpoint computer, or malware running as the same user;
* the out-of-band channel used to tell the helper the code;
* denial of service by a relay, which is possible by design and does not
  expose any secret;
* the classical protocol selected by `--no-pqc`, which is documented as not
  post-quantum secure and is not a supported way to protect against a
  quantum-capable attacker.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

1. Use the repository's private vulnerability reporting on GitHub
   (**Security** → **Report a vulnerability**). This keeps the report private
   and lets the maintainers request a CVE if needed.
2. If that is unavailable, contact the maintainers privately.

A useful report includes the version or commit, the steps to reproduce, the
platform, and what an attacker could gain.

## Supported versions

Only the latest `main` branch and the most recent release receive security
fixes.

## Safe harbour

Good-faith security research on software and machines you own or have
permission to test is welcome.
