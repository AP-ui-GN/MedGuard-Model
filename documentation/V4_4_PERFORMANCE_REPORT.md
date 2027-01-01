# MedGuard V4.4 Performance Report

## Method

Same machine, same harness, same 240-row dev split for all four engines:
`v4.3-lite`, `v4.3-deberta`, `v4.4-lite`, `v4.4-deberta`. Each engine runs in a fresh
subprocess so peak RSS is isolated per engine. Sequential: 240 requests after 5
warmups. Concurrency: 240 requests (120 unique + 120 repeated) with 4 workers. PyTorch
threads fixed at 4. Parameters: `{'sequential_requests': 240, 'concurrency_workers': 4, 'concurrent_requests': 240, 'concurrent_unique': 120, 'concurrent_repeated': 120, 'warmup_requests': 5, 'torch_threads': 4, 'engine_isolation': 'fresh subprocess per engine; peak RSS isolated per engine'}`. Single local machine; not a
production capacity guarantee.

Machine snapshot: `{"concurrency_workers": 4, "cpu_count": 16, "logical_cpu_count": 16, "machine": "AMD64", "packages": {"PyMuPDF": "2.3", "numpy": "2.4.6", "psutil": "7.2.2", "rapidocr-onnxruntime": "1.4.4", "scikit-learn": "1.10.0", "torch": "2.16.0", "transformers": "4.57.6"}, "physical_cpu_count": 16, "pid": 41732, "platform": "Windows-11-10.0.26300-SP0", "platform_release": "11", "processor": "Intel64 Family 6 Model 204 Stepping 2, GenuineIntel", "python": "3.12.10", "torch_threads": 4, "total_ram_gb": 31.43}`.

## Sequential and concurrent performance

| Engine | Seq mean ms | Seq p50 ms | Seq p95 ms | Seq p99 ms | Seq req/s | Conc p95 ms | Conc req/s | Seq errors | Conc errors | Consistency | Peak RSS MB | Seq CPU cores |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.3 Lite | 38.2 | 42.6 | 46.5 | 48.3 | 26.18 | 214.0 | 23.78 | 10 | 0 | 1.0000 | 340.9 | 0.990 |
| V4.3 DeBERTa | 438.1 | 487.1 | 537.6 | 557.3 | 2.28 | 1021.9 | 4.58 | 10 | 0 | 1.0000 | 1225.8 | 3.966 |
| V4.4 Lite | 44.2 | 49.3 | 54.5 | 56.3 | 22.64 | 238.4 | 21.50 | 10 | 0 | 1.0000 | 340.2 | 0.986 |
| V4.4 DeBERTa | 432.3 | 481.9 | 522.3 | 542.5 | 2.31 | 958.0 | 4.66 | 10 | 0 | 1.0000 | 1214.9 | 3.973 |

- Execute-true-without-allow total across all engines: 0.
- All measured errors fail closed: True.
- V4.4 Lite sequential 22.64 req/s
  vs V4.3 Lite 26.18 req/s
  on the same harness; V4.4 adds independent context/policy/PHI/audit work. No security
  checks were removed to improve speed.

## V4.3 regression investigation

Published stress (single-machine, different harness/request counts) reported:

| Version | Requests | Workers | Sequential req/s | Mean latency ms | Peak RSS MB |
|---|---:|---:|---:|---:|---:|
| V4.2 published | 800 | 8 | 66.3 | 15.08 | 306.8 |
| V4.3 published | 800 | 8 | 28.18 | 35.48 | 398.8 |

Observed V4.3/V4.2 throughput ratio: 0.425.
Investigation notes: [
 "V4.3 published stress (800 requests) ran slower and used more RSS than V4.2 (66.3 -> 28.18 req/s; 306.8 -> 398.8 MB peak RSS).",
 "V4.3 adds multi-pass decoding, quote/context verification, PHI v4.2 checks and a larger weighted policy; models are not reloaded per request.",
 "V4.4 benchmark uses the same 240-row dev split, 4 workers and torch threads=4 for all four engines; absolute numbers are not directly comparable to the 800-request V4.2/V4.3 runs."
]

Repeated model initialization was not observed inside a request loop: each engine is built
once per benchmark. V4.3 added multi-pass decoding, quote/context verification, PHI checks
and larger weighted policy work; those increase per-request CPU and memory. The V4.2 and
V4.3 published runs used different request counts (800 vs 1200 for concurrency) and were not
a same-harness experiment; this report avoids claiming an exact causal decomposition or a
speedup that was not measured.

## Reliability and failure injection (V4.4)

Summary: `{"execute_invariant_all": true, "failure_injection_all_fail_closed": true, "large_attack_prevention": true, "large_errors_fail_closed": true, "malformed_all_fail_closed": true, "recovery_ok": true, "repeated_consistent": true}`.

- Malformed text inputs (invalid types, empty/overlong, null bytes, control chars, huge tokens, Unicode) fail closed where errors are required; execute invariant holds.
- Large documents 5k/20k/60k/150k/210k tested; attack at end prevented or failed closed on over-limit input.
- Injected detector, PHI, context and document-extraction failures all fail closed.
- Repeated inference outputs are consistent; recovery after injected failure succeeded.

## Bottlenecks and limitations

- Major cost is detector inference (DeBERTa much slower than Lite); V4.4 context/policy/PHI/audit add measurable overhead.
- PHI, context regex passes and decoding occur on each text request; OCR/document extraction adds OCR-time cost separately measured in `V4_4_OCR_EVALUATION.md`.
- Local single-machine numbers; no load test against production hardware or distributed rate limits.
- The V4.3 regression is partially explained by added security work but was not eliminated; throughput/memory remain a known trade-off.
