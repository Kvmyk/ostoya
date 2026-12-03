# Embedded profile envelopes

Files in this directory are embedded in the ostoya binary.

`baseline.profile.json` is the signed baseline crypto profile. It is the
monotonicity floor: no profile weaker or older than it is accepted without
`--allow-downgrade`. It is not shipped yet, because no maintainer key exists.
Create it with `make profile-sign` from `policies/baseline-2026.json` (see
"Signing crypto profiles" in the top-level README).
