# Architecture decision records

Numbered in the order they were made. The stage is the one from SPEC section 13
that the decision belongs to.

| ADR | Title | Stage |
| --- | --- | --- |
| [0001](0001-data-types-and-interfaces.md) | C0 interfaces and serialized records | C0 |
| [0002](0002-signing-and-audit-format.md) | Signing and audit log format | C0 |
| [0003](0003-tooling-ci-docker-make.md) | Tooling, CI and Docker-based make | C0 |
| [0004](0004-isolated-compose-lab.md) | Run C0 fixtures on an internal Compose network | C0 |
| [0005](0005-transport-and-host-inspection.md) | Transport and host inspection | K1 |
| [0006](0006-crypto-levels-and-reports.md) | Crypto levels and scan reports | K1 |
| [0007](0007-crypto-profiles-signatures-monotonicity.md) | Crypto profiles, signatures and monotonicity | K2 |
| [0008](0008-crypto-plan-and-version-constraints.md) | Crypto plans, managed files and version constraints | K2 |
| [0009](0009-crypto-plan-command.md) | The crypto plan command | K2 |
| [0010](0010-host-apply-helper.md) | A fixed transactional helper on each target | K3 |
| [0011](0011-transactional-apply-engine.md) | Transactional apply engine and the confirm and rollback commands | K3 |
