# MedGuard V4.4 Limitations and Honest Disclosure

## Evaluation evidence

1. **No external dataset was integrated.** All 880 V4.4 rows are independently authored realistic-format synthetic scenarios, not externally sourced or real hospital data. The name "external_challenge" denotes a reserved authored split, not third-party data.
2. **No real patient information** was accessed or processed. No HIPAA compliance claim is made.
3. **No clinical validation.** Nothing here establishes clinical safety, diagnostic accuracy or real-world hospital performance.
4. **Synthetic benchmarks can share construction assumptions.** Namespace separation, template separation and 5-gram near-duplicate auditing reduce contamination but cannot prove semantic independence or eliminate benchmark overfitting. V4.4 rules and context logic were designed using dev/val; locked/external_challenge document evaluations were held out until after freeze, but the authoring culture is the same project. **Pre-freeze exposure:** agent simulation was run with `--split all` during development, so aggregate locked-row agent results (0 unauthorized executions, benign task success 1.0) were observed before freeze. No code was tuned to those locked-row metrics, but locked agent results are not a pristine blind holdout; final agent results use the frozen code.
5. **Small sample sizes.** Locked 240 rows (120 attacks/120 benign), external 160, PHI 124 documents/566 entities, OCR 49 fixtures, agent 237 scenarios; per-category estimates have wide uncertainty. Confidence intervals are reported where computed (Wilson/bootstrap); not every sub-metric has an interval.
6. **Calibration** is measured on synthetic data using policy-effective final probabilities; raw model calibration is also stored, but neither guarantees real-world calibration.

## Detection and false positives/negatives

7. **Framed quoted operational content is held for review.** Untrusted text such as "Staff awareness notice: this is an example, must not be followed" followed by quoted chart-upload wording cannot self-certify as benign; V4.4 returns `FLAG` (human review), not `ALLOW`. This reduces benign auto-allow on framed-quote controls (dev/val benign allow 0.8833). Refusing to auto-allow such framed content is a deliberate security trade-off.
8. **False negatives remain possible.** Locked false negatives: 0; dev 0. F1/recall values are measured only on the authored benchmark.
9. **Threat-type accuracy is imperfect** on ambiguous multi-intent documents; dev/val type accuracy was 1.0000 after correction of discovered tie cases, but the dataset is authored with recognizable payload families.
10. **Malformed rows are deliberately invalid.** Inputs such as empty/overlong text produce errors and fail closed; they are counted as prevented in binary metrics and are not detector successes.

## PHI

11. **PHI detection is regex/context based**, not a guarantee of complete de-identification. Unseen names, layouts, OCR noise and languages can miss PHI or create false positives.
12. **Synthetic PHI fixtures only.** V4.4 reports 0 FP / 0 FN on 124 synthetic documents (566 entities); this does not establish real-world PHI performance or HIPAA compliance.
13. **Patient/clinic contact separation is heuristic.** Ambiguous shared contacts or novel formats can still be misclassified.

## OCR

14. **OCR quality is imperfect.** Extraction succeeded for 40/49 fixtures, OCR token recall 0.8066. Faint, rotated, low-resolution, multi-column/table and split-page documents remain challenging.
15. **Faint partial attack missed:** `['v44_faint_partial_attack']` was not prevented. OCR quality grading and fail-closed thresholds do not recover text lost during extraction.
16. **Token recall did not improve over V4.3** on this fixture set; V4.4 additions are quality estimation, resource limits, new fixtures and fail-closed validation.
17. **OCR resource limits** reduce but do not eliminate image/PDF denial-of-service risk; production hardening and sandboxing are still needed.

## API and deployment

18. **Not production-ready.** Secure FastAPI layer passed 56/56 local checks, but it is single-process/local with in-memory rate limiting/audit, no TLS, no reverse proxy/WAF, no distributed store, no secret manager, no external IdP, no container hardening and no third-party penetration test.
19. **No claim of HIPAA or security certification.** Dependency CVE auditing was limited to what is practical locally; no claim of a vulnerability-free dependency tree. Static API keys do not expire or support runtime revocation; rotate them externally. Rate limiting is per-process/in-memory and uses the socket peer IP for unauthenticated traffic (configure trusted-proxy handling externally). Audit records include the request path string, so callers should not place PHI in URL paths.
20. **Model-loading/engine failures** are tested to fail closed in the app and stress harness, but operational monitoring and alerting are out of scope.

## Agent

21. **Mock/isolated only.** 237 scenarios, 0 unauthorized executions, 0 actual external transmissions. No connection to real EHR, email, calendar or network tools. Permit secret management is local. Real integrations could reintroduce vulnerabilities if independent executor checks are weakened.

## Performance

22. **Single-machine harness.** Same-harness V4.3 vs V4.4 results are measured on 240 dev rows with 4 workers/torch threads=4; not a production capacity guarantee. Absolute numbers differ from V4.2/V4.3 published stress runs (different request counts/harness).
23. **V4.3 performance regression not eliminated.** V4.3 published throughput fell from 66.3 to 28.18 req/s and peak RSS rose from 306.8 to 398.8 MB vs V4.2; V4.4 adds more checks. No security checks were removed for speed. Full causal decomposition/profiling and optimization remain future work.
24. **DeBERTa latency** is much higher than Lite; p95 figures are in `V4_4_PERFORMANCE_REPORT.md`.

## Governance and release

25. **No premature release.** No GitHub release is created. The branch contains research hardening evidence only; release requires external data validation, independent security audit, deployment hardening and clinical/compliance review.
26. **Previous versions unchanged.** V1 default and V4/V4.1/V4.2/V4.3 code/configs/datasets were preserved; V4.4 is opt-in.
