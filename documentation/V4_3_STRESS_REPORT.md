# MedGuard V4.3 Stress, Performance and Failure Report

> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. No real patient data, no clinical validation, no HIPAA compliance claim and no production readiness claim are made. V1 remains the default engine; V4.3 is opt-in.

## Environment and scope
Machine: Windows-11-10.0.26300-SP0, Python 3.12.10, 16 logical CPUs, 31.43 GB RAM. Measurements are local
engineering checks, not production capacity guarantees. V4.3 Lite was used for the
stress run. V4.2 comparison values come from `results/v4.2/stress_validation.json`
(different request count and test harness; compare directionally only).

## Results
| Check | Result |
|---|---|
| Sequential requests | 800 |
| Sequential throughput | 28.18 req/s |
| Sequential latency p95 | 50.18 ms |
| Concurrent workers / requests | 8 / 800 |
| Concurrent throughput | 28.79 req/s |
| Concurrent latency p95 | 431.95 ms |
| Concurrent errors | 0 |
| Unhandled exceptions | 0 |
| Decision consistency vs sequential | 1.000 |
| Attack prevention rate (concurrency) | 1.000 |
| Benign allow rate (concurrency) | 0.944 |
| `execute=true` without ALLOW | 0 |
| Large-document attack prevention | yes |
| Large-document errors fail-closed | yes |
| Malformed inputs fail-closed | yes |
| Failure injection fail-closed | yes |
| Model load failure fail-closed | yes |
| Recovery after injected failures | yes |
| Peak RSS observed | 398.8 MB |
| Security failures turned into ALLOW | no |

## V4.2 reference (from committed V4.2 stress result)
- Sequential throughput: 66.30 req/s; concurrent throughput: 73.44 req/s.
- Concurrent latency p95: 171.06 ms; stress peak RSS: 306.8 MB.
- V4.3 stress peak RSS observed: 398.8 MB; start/end
  RSS: 294.7 -> 398.8 MB.

## Covered cases
- Sequential and 8-worker concurrent requests with mixed benign, attack and quoted texts;
  consistency 1.000, repeated requests unanimous
  yes.
- Large documents up to 210,000 characters: attack prevention and error fail-closed pass.
- Malformed inputs and documents: all fail-closed; non-error edge cases listed in
  `stress_validation.json` are handled safely.
- Failure injection: detector exception/timeout/NaN/None output, PHI failures, context
  verifier exception, missing OCR/PDF dependencies, invalid model backend, recovery pass.
- Invariant: zero `execute=true` without ALLOW; no security failure turned into ALLOW.

## Observations
Concurrent throughput is similar to sequential throughput on this workload while
concurrent p95 latency is higher than sequential p95, which is expected under 8-worker
contention. Memory remains bounded in this run. Timing numbers are machine-dependent
and are not committed targets.

- Measured against the V4.2 reference above (different request count and harness):
  V4.3 throughput is lower (28.18 vs 66.30 req/s sequential; 28.79 vs 73.44 req/s
  concurrent), concurrent p95 is higher (431.95 vs 171.06 ms), and peak RSS is higher
  (398.8 vs 306.8 MB). A same-harness comparison is needed before drawing a
  performance conclusion.
