# P15: Adversarial review (fresh origins `a11` / `a12`)
Load: `core.md` and every `phase-*.md` FAIL row (not the whole files)

1. Re-run **every FAIL** on a clean origin to confirm it still reproduces.
2. Spot-check at least 10 % of PASS rows, weighted toward T0. Reject any PASS that has no E-tier evidence.
3. Deduplicate. Remove false positives, giving the technical reason for each. Assign the final severity using `core.md`.

**Exit:** `a12-review.md` written.
