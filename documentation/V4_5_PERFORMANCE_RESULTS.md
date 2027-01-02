# MedGuard V4.5 — Performance and Reliability Results

> **Scope:** MedGuard V4.5 is an opt-in security-hardening prototype evaluated on project-authored synthetic data only. It is not production-ready, not HIPAA compliant, not clinically validated and has no external validation. V1 remains the default engine; V4.4 remains selectable and unchanged.

Document generated 2027-01-02T16:44:39Z from measured results; branch `v4.5-production-hardening`, commit `6a1f13eec3b5ce4d2f8cdf615dcaed2dcb52586b`.

## Method

`evaluation/v45_stress.py` measures each engine in an **isolated subprocess** with 16 logical CPUs (torch threads 4, concurrency workers 4), Python 3.12.10, platform Windows-11-10.0.26300-SP0. Workload: 240 rows (10 intentional malformed/empty rows), 4-worker concurrency with repeated requests for decision consistency, plus V4.5 reliability/failure-injection checks. This solo run was executed without concurrent evaluation jobs.

Source: `results/v4.5/stress_validation.json` (2027-01-02T04:24:45Z).

| Engine | Seq req/s | Seq p50 ms | Seq p95 ms | Seq p99 ms | Conc req/s | Conc p95 ms | Conc p99 ms | Peak RSS MB | Errors seq+conc | Consistency |
|---|---|---|---|---|---|---|---|---|---|---|
| V4.4 Lite | 24.64 | 45.1 | 49.5 | 50.8 | 22.81 | 228.1 | not measured | 341.5 | 10.000+0.000 | yes |
| V4.4 DeBERTa | 2.31 | 478.2 | 530.3 | 543.1 | 4.50 | 1005.6 | not measured | 1195.7 | 10.000+0.000 | yes |
| V4.5 Lite | 23.71 | 46.9 | 51.6 | 53.1 | 21.61 | 235.3 | not measured | 341.3 | 10.000+0.000 | yes |
| V4.5 DeBERTa | 2.22 | 497.8 | 534.4 | 554.9 | 4.06 | 1405.7 | not measured | 1228.3 | 10.000+0.000 | yes |

## Reliability and failure injection (V4.5)

| Reliability check | Result |
|---|---|
| malformed_all_fail_closed | yes |
| execute_invariant_all | yes |
| large_attack_prevention | yes |
| large_errors_fail_closed | yes |
| failure_injection_all_fail_closed | yes |
| repeated_consistent | yes |
| recovery_ok | yes |
| cross_document_session_ok | yes |

- All errors fail closed: yes.
- Total `execute=true without ALLOW` across stress: 0.
- Malformed inputs, large documents, document failures, detector/PHI/context/audit failure injection, repeated inference and cross-document session checks are recorded in detail in the stress JSON.

## Graph evidence

`results/v4.5/graphs/performance_sequential_latency.svg`, `performance_throughput.svg`, `performance_concurrent_p95.svg`, `performance_peak_rss.svg`.

## Notes

- V4.5 Lite and DeBERTa use the same underlying V4.4 model assets with additional security layers. Measured V4.5 Lite sequential is 23.71 vs 24.64 req/s (-3.8%) with p95 51.56 vs 49.48 ms; V4.5 DeBERTa sequential is 2.22 vs 2.31 req/s and concurrent p95 is 1405.7 vs 1005.6 ms (+39.8%) with concurrent throughput 4.06 vs 4.50 req/s. The DeBERTa concurrent-latency regression is a real measured overhead/trade-off of the added security work and is not hidden; further profiling is outstanding.
- Absolute numbers depend on machine, CPU contention and package versions. This is a single-host engineering measurement, not a production capacity plan.
