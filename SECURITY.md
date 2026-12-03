# Security Policy

ostoya is designed to change the security configuration of servers. A flaw can
lock users out of their machines or weaken their defenses, so please report
problems privately.

## Reporting a vulnerability

Use **GitHub Private Vulnerability Reporting**: open the "Security" tab of this
repository and choose "Report a vulnerability". Do not open a public issue,
pull request or discussion for a suspected vulnerability.

> **Note for the repository owner:** private vulnerability reporting is not
> enabled by default. Enable it in the repository settings, under the security
> settings ("Private vulnerability reporting"), before publishing the project.

If the button is missing, open a public issue that only asks the maintainers to
enable private reporting. Include no details.

Please include the affected version or commit, the steps to reproduce, and the
impact. Remove private keys, tokens and personal data (such as IP addresses and
logins) from anything you attach.

## Supported versions

There is no release yet. Fixes go to the main branch.

## Security invariants

These are design requirements for the project. At stage C0 most of the features
they cover do not exist yet. A way to break any of them is a vulnerability.

- Cryptography is never downgraded automatically.
- Private keys never leave the target host.
- Every deployment has backup, validation, health check and rollback, and the
  dead man's switch works after the connection is lost.
- Policy profiles and content packs are accepted only with a valid signature.
- The audit log is append-only and every entry is signed.
- Automatic responses are temporary, rate limited, and never block allowlisted
  addresses.
- ostoya never acts against systems outside the user's infrastructure.
- The agent module is off by default and cannot change its own safety gate.

The authoritative list is in [AGENTS.md](AGENTS.md).

## Network and data

No telemetry. Events and incidents stay local unless the user explicitly
configures otherwise.
