# ADR 0011: Transactional apply engine and the confirm and rollback commands

- Status: accepted
- Date: 2026-12-04
- Stage: K3
- Related invariants (AGENTS.md): 2, 3, 4, 6

## Context

SPEC section 9 requires every deployment to have a backup with a checksum, a
write to a separate file, validation, a reload, a health check over a new and
separate connection, a dead man's switch that works after the connection
drops, and an audit entry for each step. It also requires a canary host when
there are several machines, and the current SSH session must stay open until
the new one is confirmed. SPEC section 11 adds `ostoya confirm|rollback
<apply-id>`. K3 must enable `mlkem768x25519-sha256` on `ssh-new` and
`X25519MLKEM768` on `nginx-new`. A broken configuration must roll back by
itself, and so must a dropped connection, through the timer on the host.

The user decided two things. Root access goes through one fixed root helper,
`/usr/local/libexec/ostoya-apply`, which is the only thing sudo allows
(ADR 0010). The dead man's switch is `systemd-run --on-active=` where systemd
runs, and otherwise a detached timer process that the helper starts. This ADR
covers the controller side: `internal/core/apply`, the transport additions and
the CLI.

## Decisions

### Helper contract (shared with ADR 0010 and the plugins)

- The controller runs `sudo -n -- /usr/local/libexec/ostoya-apply VERB SERVICE
  TX [ARG]` as an argument vector. SERVICE is `sshd`, `nginx` or `caddy`. TX is
  the apply id: 32 lowercase hex characters from `crypto/rand`
  (`apply.NewID`, `apply.ParseID`). Managed paths are fixed on both sides and
  never passed: `/etc/ssh/sshd_config.d/50-ostoya.conf`,
  `/etc/nginx/ostoya/tls.conf` and `/etc/caddy/ostoya/tls.caddy`. A test in
  `cmd/ostoya` checks that `apply.ManagedPath` matches the plugins'
  `ManagedPath` constants.
- The verbs, in order: `backup`, `arm SECONDS` (10 to 3600, default 300),
  `stage SHA256HEX` (content on standard input), `validate`, `reload`, then
  `confirm` or `rollback`. `status` can run at any time.
- Every verb prints one JSON line: `tx`, `service`, `state`, `deadline`,
  `timer`, `backup_sha256`, `existed`, `staged_sha256` and `code`. The engine
  accepts it only if it is a single line under 4 KiB, names the same
  transaction and service, and every field is well formed: a known state and
  timer, hex digests, an RFC 3339 deadline and a code matching
  `^[a-z0-9][a-z0-9-]{0,39}$`. Anything else is `ErrHelperOutput`, and the
  output is never quoted.
- Exit codes: 0 ok, 1 other, 2 usage, 3 validate or reload failed and the
  helper restored the backup, 4 locked, 5 state or checksum mismatch, 6
  expired. `HelperError` carries the verb, the exit code and the code, never
  standard error.

### Transport

- `transport.Command` gains `Stdin []byte`, capped at `transport.MaxInput`
  (16 KiB, the size limit of a managed file). `Argv` rejects a larger input,
  so the local, SSH and fake executors all enforce the cap. `String` never
  includes the input, so file content does not reach logs or errors.
  Content is sent on standard input rather than in argv because argv shows up
  in `ps` and in sudo logs and cannot contain newlines (ADR 0005).
- `transport.Pinger` is optional. The SSH executor implements it with an
  `keepalive@openssh.com` global request. Any reply proves the connection is
  alive, including a refusal. A reply that does not arrive in time closes the
  connection.

### Engine

- Plugins keep the section 6 interface. They receive the engine through
  `WithDeployer(apply.Deployer)`, and the nginx and Caddy plugins also get
  `WithEndpoint(func(transport.Host) (addr, serverName string))`. Without a
  deployer, `Apply` and `Rollback` return `ErrNotImplemented`. Plugins import
  only the types of `core/apply`, never the engine. The engine sees a plugin
  through `apply.Plugin` (`Apply` plus `Verifier`), which `plugins.Plugin`
  satisfies, so `core/apply` does not import the plugins.
- `Engine.Apply` first checks the whole request. Every change must target the
  fixed managed file of a known service on its own host, with 1 byte to 16 KiB
  of content and at most one change per service. Host ids must be unique and
  the canary must be one of them. Nothing is contacted before this check
  passes.
- Per host: open a session S and keep it open until the transaction ends. For
  each change, the plugin's `Apply` calls `Engine.Deploy`, which runs
  `backup`, `arm`, `stage`, `validate` and `reload` over S. The engine then
  checks that the plugin really deployed through it (`ErrNotDeployed`
  otherwise).
- The dead man's switch is armed before anything is written. `arm` must
  report state `armed`, a timer and a deadline, or the change is never staged.
  `stage` must report the digest of the planned bytes. A host that writes
  other bytes than the ones the operator saw in the diff fails the change.
- The health connection is retried on network failures only (refused, reset,
  closed) for at most half the step timeout, because a reload of sshd closes
  its listener for a moment. Rejected logins and host keys are final.
- Health check: a NEW connection must open, the helper must report
  `reloaded` with the planned digest over it, and the plugin's `Verify` must
  pass using a connection of its own. S must still answer a ping afterwards.
  If S was lost, the change fails, because the change may be what broke it.
- The canary goes first and alone. The other hosts are contacted only after
  the canary passed its health check. Before each later host, at least half of
  the rollback delay must remain before the earliest deadline
  (`ErrTimeBudget`), so that `ostoya confirm` can still reach every host in
  time.
- All or nothing: any failure rolls back every change sent so far, in reverse
  order. The rollback runs even if the caller's context ended. If S is dead,
  the rollback uses a new connection. If that fails too, the change is
  recorded as `timer-pending`, with its deadline and timer, and Apply returns
  `ErrTimerPending`. If `stage` was never sent, the helper cannot have written
  anything, so a failed rollback of that change counts as done
  (`not-written`). Rollback runs the helper directly over the engine's own
  session. It does not depend on plugin code paths, and `Engine.Restore`
  exists for the plugins' `Rollback`.
- Apply ends with the hosts armed. It never confirms by itself.

### Audit

- Each step is one entry: actor `ostoya`, action `crypto.apply.<step>`, target
  `<host-id>` or `<host-id>/<service>`. The steps are `begin`, `connect`,
  `backup`, `arm`, `stage`, `validate`, `reload`, `health`, `canary`,
  `budget`, `session`, `deploy`, `rollback`, `timer-pending`,
  `confirm-begin`, `check`, `confirm`, `rollback-begin` and `end`.
- Data holds only `apply_id`, `change_id`, `result` (`ok` or `failed`), a
  fixed `code`, `existed`, `sha256_before`, `sha256_after`, `deadline` and
  `timer`. `connect` adds `address`, `port` and `user`, so that confirm and
  rollback can reconnect. Data never holds file content, helper or service
  output, or plugin error text. A test plants a private key header in the
  helper's standard error and a marker in the content, and checks that
  neither reaches the log or an error.
- Fail closed: if an entry cannot be written, the transaction stops and
  everything sent so far is rolled back. If `begin` cannot be written, no host
  is contacted. Entries are written with a context detached from the
  caller's, so a cancelled command still records what happened.

### Confirm and rollback

- The signed audit log is the only state of an apply. `audit.Scan` verifies
  the log like `audit.VerifyFile` and passes each entry to a callback once
  that entry is verified. `apply.Load` uses it to rebuild hosts, changes,
  digests, deadlines and the last outcome. What it collected is used only if
  the whole log and its head verify. There is no unsigned local state file to
  tamper with.
- `Engine.Confirm` requires outcome `armed`. Over a new connection to every
  host, it checks `status` for every change (`reloaded` with the recorded
  digest) before it confirms any of them. If a check or a confirm fails
  (including exit 6, expired), every change is rolled back. A host is never
  left half confirmed on purpose. Confirm does not run the plugins' `Verify`
  again: the apply already did, and the change content is not stored. The new
  connection itself is the proof that the host still accepts logins.
- `Engine.Rollback` restores every recorded change, each over a new
  connection. An unreachable host is `ErrTimerPending` while the apply was
  not confirmed. After a confirm there is no timer any more, so it is a plain
  failure.
- `policy/accept.go` keeps its own reader. Moving it to `audit.Scan` would
  change how it handles a missing log and head, which is not a trivial
  change.

### CLI

- `ostoya crypto apply` takes the plan flags plus `--host` (a synonym of
  `--inspect`), `--canary`, `--rollback-after`, `--yes`, `--tls-address
  [host=]address[:port]` and `--server-name [host=]name`. It verifies and
  accepts the profile, inspects and plans exactly like `crypto plan`, and
  prints the diff. It refuses to apply anything unless every host was
  inspected and every service planned cleanly. Without `--yes`, an operator
  on a terminal must type `yes`. Changes without a managed file (WireGuard)
  are not deployed in K3. On success, it prints `apply-id: <id>` on standard
  output and the confirm deadline on standard error.
- `ostoya confirm <apply-id>` and `ostoya rollback <apply-id>` take
  `--identity`, `--known-hosts`, `--audit-log`, `--audit-key`, `--audit-head`
  and `--timeout`.
- Exit status: 0 done, 1 failed with no host changed (or a file or the audit
  log failed), 2 usage error, 3 profile rejected, 4 a service cannot reach
  the minimum level, 5 failed and rolled back automatically, 6 failed with
  the rollback left to the host timer.
- `cmd/ostoya/applyplugins.go` (`cryptoPluginsFor`) is the only place that
  passes `WithDeployer` and `WithEndpoint` to the plugins. Until the plugin
  options are merged, it builds the plugins without them. Their `Apply` then
  returns `ErrNotImplemented`, and every apply stops before a host is
  changed. Wiring the options is a three-line change, written out in the
  comment there.

## Consequences

- Targets need the helper, a sudo rule for it alone (ADR 0010) and the
  include hooks of ADR 0008. The deploying account is the same dedicated
  non-root account as for inspection.
- One apply per engine at a time (`ErrBusy`). The audit log has one writer
  at a time (ADR 0002), so two concurrent `ostoya` commands on one log are
  refused by the log, not by the engine.
- Every session to every host of an apply stays open until the apply ends.
  This is fine for the expected handful of hosts.
- The unit tests drive the engine with a scripted helper behind
  `transporttest.Script`, which opens a distinct session per connection and
  can drop one. They cover step order, arm before stage, a rollback at every
  failure point, the canary gate, the time budget, no content in the audit
  log or errors, the original session staying open during `Verify`, fail
  closed on audit errors, and load, confirm and rollback from the signed
  log. The lab acceptance runs (`ssh-new`, `nginx-new`, broken configuration,
  dropped connection) belong to the plugin and helper work.
