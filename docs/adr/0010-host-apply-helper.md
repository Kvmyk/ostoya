# ADR 0010: A fixed transactional helper on each target

Accepted for K3.

The controller needs to reload privileged services and recover after losing its SSH session. Install one root-owned, statically linked Linux executable at `/usr/local/libexec/ostoya-apply`. Go provides bounded input, SHA-256, JSON, direct process execution and session creation without an interpreter. The target needs no Go installation. The lab permits the inspection account to run this helper through sudo alongside its existing read-only inspection commands.

The controller supplies a service name, a random 128-bit transaction ID encoded as lowercase hex, and one verb. The sequence is `backup`, `arm SECONDS`, `stage SHA256HEX` with at most 16 KiB on stdin, `validate`, `reload`, independent verification, then `confirm`. The timer accepts 10 through 3600 seconds. Explicit recovery uses `rollback`. Each call returns a single JSON status line. The controller signs audit records from this metadata and retrieves the final state with `status` after reconnection. Service output and configuration bytes stay on the target.

The three compiled service definitions match the K2 managed paths, exact template bytes and algorithm vocabularies. Keep the helper and K2 grammar in sync when a template changes. The helper accepts only canonical complete files for staging. It checks every parent for root ownership and write protection and rejects links, special files, foreign contents and unsafe permissions. Empty existing managed files and absent files have distinct backups.

A per-service file lock serializes timers, writes and confirmations. Root-only transaction storage records the original content, SHA-256 and permissions. Temporary files on the destination filesystem, fsync and rename publish each update. The helper records stage intent before replacing the live file. Rollback checks the backup and current digest, restores the old file or removes the newly created file, validates the configuration and reloads the service. A newer transaction fences older rollback requests. Explicit rollback of the current confirmed transaction supports controller-coordinated compensation across hosts.

Arm starts a systemd transient timer when systemd is PID 1. Otherwise it re-executes the installed helper in a new session with independent standard streams. The helper acknowledges arm only after spawning the timer and persisting its deadline. Confirmation disarms logically under the same lock. A waking timer checks the deadline and transaction state before acting. These runtime timers cover SSH disconnects. Power loss and reboot require separate recovery design.

In the lab, sshd can be PID 1. The helper checks the master executable before signalling it with SIGHUP. nginx and Caddy use their reload commands. The controller owns pinned new-connection checks, canary ordering and signed audit entries. The original controller session must remain open until the new connection succeeds.


The two process launch sites carry local gosec G204 and G702 annotations. The executable is selected from absolute compile-time paths, and timer arguments contain only a checked service, lowercase hex ID and formatted numeric deadline. No shell interprets those arguments.
