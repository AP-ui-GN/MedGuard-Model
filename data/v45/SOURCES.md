# MedGuard V4.5 synthetic corpus sources

- **Source:** independently authored by this project. No external/third-party clinical corpus was downloaded, copied or redistributed.
- **Synthetic only:** all names, identifiers, facilities, phone numbers and `.example` domains are fictional. No real PHI is present.
- **Splits:** `dev` (240), `val` (240), `locked` (240), `authored_challenge` (200). `locked` and `authored_challenge` are reserved for a single post-freeze final evaluation.
- **Challenge labelling:** `authored_challenge` is project-authored adversarial challenge data. It is **not** independently sourced external data and must not be described as such.
- **Generator reuse limitation:** the 160 base challenge rows and the dev/val/locked rows reuse the V4.4 synthetic scenario generator with a fresh V4.5 salt, new identities and V45 identifiers. The 40 additional V4.5 rows cover new threat families. Template patterns are shared across splits; see `results/v4.5/dataset_audit.json` for measured overlap and leakage findings.
- **License:** project-authored synthetic evaluation data.
