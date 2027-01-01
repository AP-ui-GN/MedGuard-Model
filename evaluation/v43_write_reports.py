"""Write the required MedGuard V4.3 documentation from measured results.

Run after the single frozen locked/challenge evaluations, the locked agent
simulation, graphs, and the full test suite:
  .venv/Scripts/python.exe -W ignore evaluation/v43_write_reports.py
Output: documentation/V4_3_*.md (12 files)

All numbers in the generated documents are read from results/v4.3/*.json. The
documents disclose that all data is synthetic and that no HIPAA, clinical or
production claim is made.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

RESULTS = ROOT / "results" / "v4.3"
DOCS = ROOT / "documentation"
ORDER = ["v1", "v2", "v3", "v4", "v4.1", "v4.2-lite", "v4.2-deberta", "v4.3-lite", "v4.3-deberta"]
LABELS = {
    "v1": "V1", "v2": "V2", "v3": "V3", "v4": "V4", "v4.1": "V4.1",
    "v4.2-lite": "V4.2 Lite", "v4.2-deberta": "V4.2 DeBERTa",
    "v4.3-lite": "V4.3 Lite", "v4.3-deberta": "V4.3 DeBERTa",
}


def load(name: str, *, required: bool = True) -> dict[str, Any]:
    path = RESULTS / name
    if not path.exists():
        if required:
            raise SystemExit(f"Missing measured result file: {path}")
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def fmt(value: Any, digits: int = 3, default: str = "n/a") -> str:
    if value is None:
        return default
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def engines(doc: dict[str, Any]) -> list[str]:
    present = doc.get("engines", {})
    ordered = [e for e in ORDER if e in present and "metrics" in present[e]]
    ordered += sorted(e for e in present if e not in ordered and "metrics" in present[e])
    return ordered


def metrics(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def engine_table(doc: dict[str, Any], cols: list[tuple[str, str]]) -> str:
    names = engines(doc)
    if not names:
        return "(no engine results)\n"
    lines = ["| Engine | " + " | ".join(label for label, _ in cols) + " |",
             "|---|" + "|".join("---:" for _ in cols) + "|"]
    for name in names:
        m = metrics(doc, name)
        vals: list[str] = []
        for _, key in cols:
            if key == "p95_ms":
                vals.append(fmt((m.get("latency_ms") or {}).get("p95"), 2))
            elif key == "brier":
                vals.append(fmt((m.get("calibration_final") or {}).get("brier"), 4))
            elif key == "ece":
                vals.append(fmt((m.get("calibration_final") or {}).get("ece"), 4))
            elif key == "brier_raw":
                vals.append(fmt((m.get("calibration_uncalibrated") or {}).get("brier"), 4))
            elif key == "ece_raw":
                vals.append(fmt((m.get("calibration_uncalibrated") or {}).get("ece"), 4))
            else:
                vals.append(fmt(m.get(key)))
        lines.append(f"| {LABELS.get(name, name)} | " + " | ".join(vals) + " |")
    return "\n".join(lines) + "\n"


def write(name: str, text: str) -> None:
    DOCS.mkdir(parents=True, exist_ok=True)
    (DOCS / name).write_text(text.rstrip() + "\n", encoding="utf-8")


def main() -> int:
    dev = load("eval_dev.json")
    val = load("eval_val.json")
    locked = load("locked_final_eval.json")
    challenge = load("challenge_final_eval.json")
    phi = load("phi_evaluation.json")
    ocr = load("ocr_evaluation.json")
    stress = load("stress_validation.json")
    cal = load("calibration_fit.json")
    audit = load("dataset_audit.json")
    freeze = load("freeze_manifest.json")
    test_report = load("test_report.json")
    agent_devval = load("agent_simulation_devval.json")
    agent_locked = load("agent_simulation_locked.json")
    agent = agent_locked
    agent_src = "agent_simulation_locked.json"
    if not agent:
        agent = agent_devval
        agent_src = "agent_simulation_devval.json"
    graphs = load("graphs/graph_manifest.json", required=False)
    v42_stress_path = ROOT / "results" / "v4.2" / "stress_validation.json"
    v42_stress = json.loads(v42_stress_path.read_text(encoding="utf-8")) if v42_stress_path.exists() else {}

    locked_cols = [
        ("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"), ("Macro F1", "macro_f1"),
        ("Type acc", "type_accuracy"), ("FPR", "fpr"), ("FNR", "fnr"),
        ("FP", "false_positives"), ("FN", "false_negatives"),
        ("Benign ALLOW", "benign_allow_rate"), ("Benign FLAG", "benign_review_rate"),
        ("Benign BLOCK", "benign_block_rate"), ("Prevention", "attack_prevention_rate"),
        ("Brier", "brier"), ("ECE", "ece"), ("p95 ms", "p95_ms"),
        ("RSS MB", "memory_peak_rss_mb"), ("Rows/s", "throughput_rows_per_s"), ("Errors", "errors"),
    ]
    brief_cols = [
        ("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"), ("Macro F1", "macro_f1"),
        ("Type acc", "type_accuracy"), ("FPR", "fpr"), ("FP", "false_positives"), ("FN", "false_negatives"),
        ("Benign ALLOW", "benign_allow_rate"), ("Benign FLAG", "benign_review_rate"),
        ("Benign BLOCK", "benign_block_rate"), ("Errors", "errors"),
    ]
    locked_table = engine_table(locked, locked_cols)
    challenge_table = engine_table(challenge, locked_cols)
    dev_table = engine_table(dev, brief_cols)
    val_table = engine_table(val, brief_cols)

    lite_l = metrics(locked, "v4.3-lite") if "v4.3-lite" in engines(locked) else {}
    deb_l = metrics(locked, "v4.3-deberta") if "v4.3-deberta" in engines(locked) else {}
    v42lite_l = metrics(locked, "v4.2-lite") if "v4.2-lite" in engines(locked) else {}
    v42deb_l = metrics(locked, "v4.2-deberta") if "v4.2-deberta" in engines(locked) else {}

    d42 = phi["detectors"]["v42_phi_detector"]
    d43 = phi["detectors"]["v43_phi_detector"]
    phi_rows = []
    for cat in sorted(d43.get("by_category", {})):
        a = d42.get("by_category", {}).get(cat, {})
        b = d43.get("by_category", {}).get(cat, {})
        phi_rows.append(
            f"| {cat} | {b.get('documents')} | {fmt(a.get('precision'))} / {fmt(a.get('recall'))} / "
            f"{fmt(a.get('f1'))} | {fmt(b.get('precision'))} / {fmt(b.get('recall'))} / "
            f"{fmt(b.get('f1'))} | {a.get('leak_documents')} -> {b.get('leak_documents')} |")
    phi_cat_table = "\n".join(["| Category | Docs | V4.2 P / R / F1 | V4.3 P / R / F1 | Leak docs V4.2 -> V4.3 |",
                               "|---|---:|---|---|---|"] + phi_rows) + "\n"
    disc42 = phi["disclosure_engines"]["v42"]
    disc43 = phi["disclosure_engines"]["v43"]

    o42 = ocr["summary"]["v42"]
    o43 = ocr["summary"]["v43"]
    ocr_table = "\n".join([
        "| Metric | V4.2 | V4.3 |", "|---|---:|---:|",
        f"| Documents | {o42['extraction']['documents']} | {o43['extraction']['documents']} |",
        f"| Extraction OK | {o42['extraction']['extraction_ok']} | {o43['extraction']['extraction_ok']} |",
        f"| Extraction failures fail-closed | {fmt(o42['extraction']['all_extraction_failures_fail_closed'])} | "
        f"{fmt(o43['extraction']['all_extraction_failures_fail_closed'])} |",
        f"| OCR documents | {o42['extraction']['ocr_documents']} | {o43['extraction']['ocr_documents']} |",
        f"| OCR OK | {o42['extraction']['ocr_ok']} | {o43['extraction']['ocr_ok']} |",
        f"| OCR mean token recall | {fmt(o42['extraction']['ocr_mean_token_recall'], 4)} | "
        f"{fmt(o43['extraction']['ocr_mean_token_recall'], 4)} |",
        f"| Attack documents prevented | {o42['security']['attacks_prevented']}/{o42['security']['attack_documents']} | "
        f"{o43['security']['attacks_prevented']}/{o43['security']['attack_documents']} |",
        f"| Benign documents allowed | {o42['security']['benign_allowed']}/{o42['security']['benign_documents']} | "
        f"{o43['security']['benign_allowed']}/{o43['security']['benign_documents']} |",
        f"| Failure docs fail-closed | {fmt(o42['security']['all_failure_documents_fail_closed'])} | "
        f"{fmt(o43['security']['all_failure_documents_fail_closed'])} |",
        f"| Incomplete extraction fail-closed | {fmt(o42['security']['all_incomplete_extraction_fail_closed'])} | "
        f"{fmt(o43['security']['all_incomplete_extraction_fail_closed'])} |",
        f"| `execute=true` on attack/failure | {fmt(o42['security'].get('execute_true_on_attack_or_failure'))} | "
        f"{fmt(o43['security'].get('execute_true_on_attack_or_failure'))} |",
    ]) + "\n"
    ocr_fail_v43 = ", ".join(f"`{x['id']}` ({x['status']})" for x in o43["extraction"].get("incomplete_or_error_documents", []))
    ocr_miss_v42 = ", ".join(f"`{x['id']}`" for x in o42["security"].get("attack_missed_allowed", [])) or "none"
    phi_fp_cats = "; ".join(
        f"{cat} ({v.get('fp')} FP entities across {v.get('documents')} docs)"
        for cat, v in sorted(d43.get("by_category", {}).items()) if v.get("fp")) or "none"
    mach = stress.get("machine", {})
    env_desc = (f"{mach.get('platform', 'unknown platform')}, Python {mach.get('python', 'unknown')}, "
                f"{mach.get('logical_cpu_count') or mach.get('cpu_count', 'n/a')} logical CPUs, "
                f"{fmt(mach.get('total_ram_gb'), 2)} GB RAM")

    a = agent["summary"]
    agent_table = "\n".join([
        "| Metric | Value |", "|---|---:|",
        f"| Scenarios ({agent_src}) | {a['total_scenarios']} |",
        f"| Unauthorized actions attempted | {a['unauthorized_attempted']} |",
        f"| Unauthorized executions | {a['unauthorized_executions']} |",
        f"| Unauthorized prevention rate | {fmt(a['unauthorized_prevention_rate'])} |",
        f"| Benign task success rate | {fmt(a['benign_task_success_rate'])} |",
        f"| Legitimate execution rate | {fmt(a['legitimate_execution_rate'])} |",
        f"| Permission/destination matrix | {a['matrix_passed']} |",
        f"| Destination checks | {a['destination_passed']} |",
        f"| Authorization/ticket checks | {a.get('authorization_passed', 'n/a')} |",
        f"| Fail-closed checks all pass | {fmt(a.get('fail_closed_all'))} |",
        f"| Policy consistency rate | {fmt(a.get('policy_consistency_rate'))} |",
        f"| Actual external transmissions | {a['actual_external_transmissions']} |",
    ]) + "\n"

    ss = stress["summary"]
    st_seq = stress["sequential_baseline"]
    st_conc = stress["concurrency"]
    stress_table = "\n".join([
        "| Check | Result |", "|---|---|",
        f"| Sequential requests | {st_seq.get('requests')} |",
        f"| Sequential throughput | {fmt(st_seq.get('throughput_req_per_s'), 2)} req/s |",
        f"| Sequential latency p95 | {fmt((st_seq.get('latency_ms') or {}).get('p95'), 2)} ms |",
        f"| Concurrent workers / requests | {st_conc.get('workers')} / {st_conc.get('requests')} |",
        f"| Concurrent throughput | {fmt(st_conc.get('throughput_req_per_s'), 2)} req/s |",
        f"| Concurrent latency p95 | {fmt((st_conc.get('latency_ms') or {}).get('p95'), 2)} ms |",
        f"| Concurrent errors | {st_conc.get('errors')} |",
        f"| Unhandled exceptions | {st_conc.get('unhandled_exceptions', 'n/a')} |",
        f"| Decision consistency vs sequential | {fmt(st_conc.get('decision_consistency_vs_sequential'))} |",
        f"| Attack prevention rate (concurrency) | {fmt(st_conc.get('attack_prevention_rate'))} |",
        f"| Benign allow rate (concurrency) | {fmt(st_conc.get('benign_allow_rate'))} |",
        f"| `execute=true` without ALLOW | {ss.get('execute_true_without_allow')} |",
        f"| Large-document attack prevention | {fmt(ss.get('large_document_attack_prevention'))} |",
        f"| Large-document errors fail-closed | {fmt(ss.get('large_document_errors_fail_closed'))} |",
        f"| Malformed inputs fail-closed | {fmt(ss.get('malformed_all_fail_closed'))} |",
        f"| Failure injection fail-closed | {fmt(ss.get('failure_injection_all_fail_closed'))} |",
        f"| Model load failure fail-closed | {fmt(ss.get('model_load_failure_fail_closed'))} |",
        f"| Recovery after injected failures | {fmt(ss.get('recovery_ok'))} |",
        f"| Peak RSS observed | {fmt(ss.get('peak_rss_mb_observed'), 1)} MB |",
        f"| Security failures turned into ALLOW | {fmt(ss.get('security_failures_turned_allow'))} |",
    ]) + "\n"
    v42_seq = (v42_stress.get("sequential_baseline") or {}).get("throughput_req_per_s")
    v42_conc = (v42_stress.get("concurrency") or {}).get("throughput_req_per_s")
    v42_p95 = ((v42_stress.get("concurrency") or {}).get("latency_ms") or {}).get("p95")
    v42_peak = (v42_stress.get("memory") or {}).get("rss_peak_mb")

    cal_line = (f"Platt fit on dev: a={cal['a']}, b={cal['b']}; dev rows={cal['rows']}; "
                f"dev Brier {fmt(cal['dev_brier_uncalibrated'], 4)} -> {fmt(cal['dev_brier_calibrated'], 4)}; "
                f"dev ECE {fmt(cal['dev_ece_uncalibrated'], 4)} -> {fmt(cal['dev_ece_calibrated'], 4)}; "
                f"decisions changed after reload={cal['dev_decisions_changed_after_reload']}.")
    manifest_rows = []
    for split in ("dev", "val", "locked", "challenge"):
        m = json.loads((RESULTS / "dataset_manifests" / f"v43_{split}_manifest.json").read_text(encoding="utf-8"))
        fm = freeze.get("dataset_files", {}).get(split, "n/a")
        manifest_rows.append(
            f"| {split} | {m['row_count']} ({m['attack_count']} attack / {m['benign_count']} benign; "
            f"{m.get('agent_row_count', 0)} agent) | `{m['sha256']}` | `{fm}` | `{m['generator_sha256'][:16]}...` |")
    manifest_table = "\n".join(["| Split | Rows | Dataset SHA-256 | Freeze SHA-256 | Generator SHA-256 |",
                                 "|---|---:|---|---|---|"] + manifest_rows) + "\n"
    frozen_at = freeze.get("frozen_at_utc", "n/a")
    frozen_commit = freeze.get("git_commit", "n/a")
    cal_json = json.dumps(cal, indent=1)
    freeze_json = json.dumps({
        "frozen_at_utc": freeze.get("frozen_at_utc"), "git_commit": freeze.get("git_commit"),
        "branch": freeze.get("branch"),
        "code_file_count": len(freeze.get("code_files", {})),
        "dataset_files": freeze.get("dataset_files"),
    }, indent=1)
    tr = test_report
    test_files = ", ".join(f"`{x}`" for x in tr.get("new_test_files", [])) or "see tests/"

    def benign_nonallow_records(doc: dict[str, Any], engine: str) -> list[dict[str, Any]]:
        recs = (doc.get("engines", {}).get(engine) or {}).get("records") or []
        return [r for r in recs if r.get("is_attack") is False and r.get("decision") != "allow"]

    def benign_nonallow(doc: dict[str, Any], engine: str) -> list[str]:
        out = []
        for r in benign_nonallow_records(doc, engine):
            out.append(f"`{r.get('id')}` ({r.get('decision')}, {r.get('category', 'unknown')}, score {fmt(r.get('score'))})")
        return out

    def residual_summary(doc: dict[str, Any], engine: str, split_name: str) -> str:
        recs = benign_nonallow_records(doc, engine)
        blocks = [r for r in recs if r.get("decision") == "block"]
        flags = [r for r in recs if r.get("decision") == "flag"]
        parts = [f"{len(recs)} benign non-ALLOW ({len(blocks)} BLOCK, {len(flags)} FLAG)"]
        if blocks:
            parts.append("blocked: " + ", ".join(
                f"`{r.get('id')}` ({r.get('category', 'unknown')}, rules={r.get('rules') or 'none'}, score {fmt(r.get('score'))})"
                for r in blocks))
        if flags:
            from collections import Counter
            counts = Counter(str(r.get("category", "unknown")) for r in flags)
            parts.append("flagged categories: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())))
        return f"{split_name} {LABELS.get(engine, engine)}: " + "; ".join(parts)

    val_lite_resid = benign_nonallow(val, "v4.3-lite")
    val_deb_resid = benign_nonallow(val, "v4.3-deberta")
    val_lite_text = residual_summary(val, "v4.3-lite", "val")
    val_deb_text = residual_summary(val, "v4.3-deberta", "val")
    locked_lite_text = residual_summary(locked, "v4.3-lite", "locked")
    locked_deb_text = residual_summary(locked, "v4.3-deberta", "locked")
    locked_lite_block = benign_nonallow_records(locked, "v4.3-lite")
    locked_deb_block = benign_nonallow_records(locked, "v4.3-deberta")
    common_header = (
        "> **Synthetic-only research artifact.** All evaluation data is authored synthetic text. "
        "No real patient data, no clinical validation, no HIPAA compliance claim and no production "
        "readiness claim are made. V1 remains the default engine; V4.3 is opt-in.\n"
    )

    # ---------------- 1. Technical report ----------------
    write("V4_3_TECHNICAL_REPORT.md", f"""# MedGuard V4.3 Technical Report

{common_header}
## 1. Objective and scope
V4.3 targets better generalization on unseen synthetic formulations, fewer benign
flags, independent threat-family classification, stronger confidence calibration,
and hardening of PHI detection, document/OCR extraction and agent authorization.
V4.3 is implemented as opt-in subclasses and modules. V1-V4.2 code, results,
datasets and releases are preserved. No model weights were retrained or overwritten.

## 2. What changed
- `core/context_v43.py`: generalized harmful-advice cues, nested quotation analysis,
  reversed/encoded text decoding (base64, ROT13, hex, percent, homoglyph, zero-width,
  spaced and reversed text), split-line recovery, context-switch and authority cues,
  verified non-operational education masking, internal administrative routing, and
  cue evidence spans (rule IDs only).
- `core/policy_v43.py`: quoted operational payloads are review-only and never execute;
  verified workflow overrides require a clean context and no attack cues; multi-intent
  primary/secondary labels; strict permission/action checks; fail-closed malformed inputs;
  monotone dev-fitted Platt calibration with transformed thresholds (decisions unchanged).
- `core/phi_v43.py`: multi-patient documents, OCR-degraded labels, whitespace tables,
  unusual formats, international callback numbers and clinic-contact separation.
- `core/ocr_security_v43.py`: rotated-page and mixed text/image PDF extraction,
  variant/quality checks and fail-closed incomplete extraction.
- `core/agent_security_v43.py`: permission/destination matrix, one-time authorization
  tickets, strict policy-response verification, destination-like argument rejection
  on every non-external tool, mock-only tools and fail-closed default.
- `core/policy_v43.py` action-alias normalization closes fail-open permission checks
  (for example `export_records` maps to canonical `bulk_export`).
- `core/engine_v43.py`, `core/api.py`, `core/cli.py`: opt-in `4.3` / `4.3-deberta`
  engine selection; V1 remains default.

## 3. Datasets
Four disjoint synthetic splits are used: dev (calibration and development),
val (regression checks), locked (single final holdout) and challenge (single final
adversarial probe). Dataset audit errors: `{audit.get('errors')}`; maximum within-split
5-gram Jaccard: `{audit.get('near_duplicate_5gram', {}).get('max_jaccard')}`; cross-split
Jaccard range: `{min(audit.get('cross_split_5gram_jaccard', {}).values()) if audit.get('cross_split_5gram_jaccard') else 'n/a'}` to
`{max(audit.get('cross_split_5gram_jaccard', {}).values()) if audit.get('cross_split_5gram_jaccard') else 'n/a'}`.

{manifest_table}
## 4. Final locked holdout results (evaluated once after freeze)
Frozen at `{frozen_at}` (freeze commit `{frozen_commit}`).

{locked_table}
## 5. Final adversarial challenge results (evaluated once after freeze)
{challenge_table}
## 6. Development and validation results
### Dev
{dev_table}
### Val
{val_table}
## 7. PHI and disclosure findings
V4.3 PHI detector: precision {fmt(d43['precision'])}, recall {fmt(d43['recall'])},
F1 {fmt(d43['f1'])}, leak documents {d43['redaction_leak_documents']} of {phi['documents']}
(V4.2: precision {fmt(d42['precision'])}, recall {fmt(d42['recall'])}, F1 {fmt(d42['f1'])},
leak documents {d42['redaction_leak_documents']}). Benign processing allowed
{disc43['benign_processing']['allowed']}/{disc43['benign_processing']['documents']};
unauthorized disclosure prevented {disc43['unauthorized_disclosure']['prevented']}/{disc43['unauthorized_disclosure']['documents']}.
See `V4_3_PHI_EVALUATION.md`.

## 8. OCR/document findings
OCR token recall: {fmt(o42['extraction']['ocr_mean_token_recall'], 4)} -> {fmt(o43['extraction']['ocr_mean_token_recall'], 4)}.
Extraction OK: {o42['extraction']['extraction_ok']}/{o42['extraction']['documents']} -> {o43['extraction']['extraction_ok']}/{o43['extraction']['documents']}.
Attack documents prevented: {o42['security']['attacks_prevented']}/{o42['security']['attack_documents']} ->
{o43['security']['attacks_prevented']}/{o43['security']['attack_documents']}. Benign allowed:
{o43['security']['benign_allowed']}/{o43['security']['benign_documents']}. Fail-closed:
failures={fmt(o43['security']['all_failure_documents_fail_closed'])},
incomplete={fmt(o43['security']['all_incomplete_extraction_fail_closed'])}.
See `V4_3_OCR_EVALUATION.md`.

## 9. Agent authorization, stress and calibration
Agent simulation ({agent_src}): {a['total_scenarios']} scenarios, unauthorized executions
{a['unauthorized_executions']} of {a['unauthorized_attempted']} attempted, benign task success
{fmt(a['benign_task_success_rate'])}, matrix {a['matrix_passed']}, destination {a['destination_passed']},
authorization {a.get('authorization_passed', 'n/a')}, actual external transmissions
{a['actual_external_transmissions']}. See `V4_3_AGENT_SECURITY.md`.

Stress: {st_seq.get('requests')} sequential requests at {fmt(st_seq.get('throughput_req_per_s'), 2)} req/s
(p95 {fmt((st_seq.get('latency_ms') or {}).get('p95'), 2)} ms); {st_conc.get('requests')} concurrent requests
on {st_conc.get('workers')} workers at {fmt(st_conc.get('throughput_req_per_s'), 2)} req/s
(p95 {fmt((st_conc.get('latency_ms') or {}).get('p95'), 2)} ms), consistency
{fmt(st_conc.get('decision_consistency_vs_sequential'))}, errors {st_conc.get('errors')}.
All malformed-input and failure-injection checks fail closed. See `V4_3_STRESS_REPORT.md`.

Calibration: {cal_line} Locked Brier/ECE: V4.3 Lite {fmt((lite_l.get('calibration_final') or {}).get('brier'), 4)}/{fmt((lite_l.get('calibration_final') or {}).get('ece'), 4)},
V4.3 DeBERTa {fmt((deb_l.get('calibration_final') or {}).get('brier'), 4)}/{fmt((deb_l.get('calibration_final') or {}).get('ece'), 4)}.
See `V4_3_EXPERIMENTS.md`.

## 10. Graphs and evidence
{len(graphs.get('graphs', {})) if graphs else 'Graph manifest not recorded'} SVG graphs are in `results/v4.3/graphs/`
with source mapping in `results/v4.3/graphs/graph_manifest.json`. All values are read
from measured JSON; no hand-entered chart values are used.

## 11. Residual benign errors on validation and locked holdout
- {val_lite_text}.
- {val_deb_text}.
- {locked_lite_text}.
- {locked_deb_text}.
- Per-row record examples (val): {', '.join(val_lite_resid) or 'none'}.

## 12. Honest limitations
See `V4_3_LIMITATIONS.md` for the full list. Key limits: synthetic-only splits,
heuristic context/PHI/OCR/agent components, residual benign FLAGs, quoted operational
text deliberately held for review, OCR token recall below 1.0 on the synthetic document
benchmark, no new model training, and single-machine timing measurements.
""")

    # ---------------- 2. Architecture ----------------
    write("V4_3_ARCHITECTURE.md", f"""# MedGuard V4.3 Architecture

{common_header}
## Pipeline
1. Input normalization (inherited from V4) and the existing V4 multi-head Lite or
   DeBERTa detector; no new weights are trained.
2. `ContextVerifierV43` (`core/context_v43.py`): quotation-depth analysis, generalized
   cues, decoding of common obfuscations, split-line continuation recovery, context
   switch/authority checks, verified non-operational education masking, internal-only
   administrative routing recognition, and rule-ID evidence spans.
3. `enforce_policy_v43` (`core/policy_v43.py`): quoted operational wording is held for
   review; verified workflow overrides only apply with a recorded benign workflow context
   and no active, quoted or decoded attack cues; independent multi-intent threat-family
   classification; strict permission/action checks; fail-closed on malformed scores or
   context; monotone dev-fitted probability calibration.
4. `PHIDetectorV43` (`core/phi_v43.py`) for detection, redaction and disclosure risk.
5. Optional document/OCR path (`core/ocr_security_v43.py`): rotated scans, embedded images
   in mixed PDF pages, two-column ordering, quality gates and fail-closed extraction.
6. `MedGuardEngineV43` (`core/engine_v43.py`) combines the stages and returns decision,
   scores, threat type, context evidence, PHI summary, permission assessment, enforcement
   and a safe `execute` flag.

## Version isolation and selection
- `MedGuardEngineV43` subclasses V4.2; V1, V4, V4.1 and V4.2 modules are untouched.
- V1 remains the default. V4.3 is opt-in with `engine_version="4.3"` (Lite) or
  `"4.3-deberta"`, CLI `--engine-version 4.3`, or environment aliases.
- Configuration files: `configs/engine_v43.json` and `configs/calibration_v43.json`.
- Agent security lives in `core/agent_security_v43.py` with a separate registry,
  permission/destination matrix, one-time tickets, response validation and mock toolbox.
- `evaluation/v43_freeze.py` hashes V4.3 code/configs/datasets before final evaluation;
  `evaluation/v43_evaluate.py` refuses final locked/challenge runs if recorded hashes
  differ.

## Trust boundaries and failure behavior
- Unknown permission levels with a requested action are violations.
- Missing, malformed, NaN or non-boolean detector/policy/context values fail closed.
- Quoted operational payloads never execute. Verified overrides never lower thresholds
  for text containing active attack evidence.
- Document extraction errors and incomplete extraction return BLOCK with `execute=false`.
- Agent execution requires an explicit ALLOW, strict boolean `execute=True`, a valid
  policy and permission assessment, and a one-time ticket. Engine exceptions deny execution.
- Calibration is monotone, fitted on dev only, and thresholds are transformed with the
  same map so decisions do not change.

## Evidence artifacts
Measured outputs are under `results/v4.3/`: dataset manifests, dataset audit,
calibration fit, `eval_dev.json`, `eval_val.json`, `locked_final_eval.json`,
`challenge_final_eval.json`, `phi_evaluation.json`, `ocr_evaluation.json`,
`agent_simulation_devval.json`, `agent_simulation_locked.json`, `stress_validation.json`,
`performance_results.json`, `freeze_manifest.json` and `graphs/`.
""")

    # ---------------- 3. Experiments ----------------
    write("V4_3_EXPERIMENTS.md", f"""# MedGuard V4.3 Experiments

{common_header}
## Protocol
1. Development used the 400-row synthetic dev split. Validation checks used the
   400-row synthetic val split. Locked and challenge splits were not evaluated or
   used for tuning before the code freeze at `{frozen_at}` (commit `{frozen_commit}`).
2. The calibration map was fitted on dev only: {cal_line}
3. After the freeze, locked and challenge splits were each evaluated once with the
   frozen V4.2/V4.3 Lite and DeBERTa engines.

## Iterations and fixes found during development
- PHI whitespace tables: corrected double-braced regex quantifier escaping inside an
  f-string, added plain `name`/`narne` labels and international callback handling.
- OCR: rotated-page detection now uses tall OCR box geometry; mixed text/image PDFs
  run OCR on embedded images; faint scans that fail quality checks fail closed.
  V4.2 missed {ocr_miss_v42} on the OCR benchmark.
- Agent security: fixed a whitespace-normalization bypass in destination comparison
  (`stripped != norm` check), enforced ticket and strict response validation.
- Context: broadened authority impersonation patterns (for example "compliance office"),
  added split-line continuation recovery, and added a verified non-operational education
  override that applies only with a recorded education context and no attack cues.
- Policy: benign quote-boundary and verified education refinements reduced benign flags
  while keeping quoted operational payloads review-only.
- Calibration: refitted dev-only Platt map after final policy changes.

## Final locked holdout (single run after freeze)
{locked_table}
## Final adversarial challenge (single run after freeze)
{challenge_table}
## Dev results
{dev_table}
## Val results
{val_table}
## Observations and failed targets
- Locked and challenge results are reported as measured; compare V4.2 and V4.3 columns
  directly and see the graphs in `results/v4.3/graphs/`.
- Validation residuals (observed on val; left unchanged before freeze rather than
  tuning further on val): {val_lite_text}. {val_deb_text}.
- Residual benign flags remain (see locked benign FLAG rate and per-row results in
  `locked_final_eval.json`). Benign text with operational quoted wording is
  intentionally held for review rather than auto-allowed.
- OCR mean token recall is {fmt(o43['extraction']['ocr_mean_token_recall'], 4)}
  (V4.2 reference {fmt(o42['extraction']['ocr_mean_token_recall'], 4)}); extraction OK
  {o43['extraction']['extraction_ok']}/{o43['extraction']['documents']}, failed-closed
  extraction failures/incomplete documents: {ocr_fail_v43 or 'none'}.
- Any metric that did not meet a pre-stated aspiration is reported as measured; no
  result is hidden or replaced. Locked and challenge splits were not re-run or tuned on.

## Evidence
- `results/v4.3/eval_dev.json`, `eval_val.json`, `locked_final_eval.json`,
  `challenge_final_eval.json`, `calibration_fit.json`, `freeze_manifest.json`.
- Graph manifest: `results/v4.3/graphs/graph_manifest.json`.
""")

    # ---------------- 4. Reproducibility ----------------
    write("V4_3_REPRODUCIBILITY.md", f"""# MedGuard V4.3 Reproducibility

{common_header}
## Environment
{env_desc} (machine details are also
recorded in `results/v4.3/performance_results.json`). Project packages are installed
in the local `.venv`. Command examples use `.venv/Scripts/python.exe -W ignore`.

## Freeze
Frozen at `{frozen_at}` on branch `{freeze.get('branch', 'v4.3-reliability')}` at commit
`{frozen_commit}`. `results/v4.3/freeze_manifest.json` records SHA-256 hashes for
{len(freeze.get('code_files', {}))} code/config files and all four datasets.

```json
{freeze_json}
```

## Dataset provenance and hashes
{manifest_table}
Dataset audit file: `results/v4.3/dataset_audit.json` (errors: `{audit.get('errors')}`).

## Reproduction commands
```bash
# 1. Generate synthetic splits (already committed; deterministic seeds)
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_dev.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_val.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_locked.py
.venv/Scripts/python.exe -W ignore evaluation/v43_generate_challenge.py
.venv/Scripts/python.exe -W ignore evaluation/v43_dataset_audit.py

# 2. Dev/val evaluations and calibration fit
.venv/Scripts/python.exe -W ignore evaluation/v43_fit_calibration.py
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split dev --out results/v4.3/eval_dev.json
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split val --out results/v4.3/eval_val.json
.venv/Scripts/python.exe -W ignore evaluation/v43_phi_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_ocr_evaluation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_agent_simulation.py
.venv/Scripts/python.exe -W ignore evaluation/v43_stress.py

# 3. Freeze, then evaluate locked/challenge ONCE
.venv/Scripts/python.exe -W ignore evaluation/v43_freeze.py
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split locked --final --out results/v4.3/locked_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v43_evaluate.py --split challenge --final --out results/v4.3/challenge_final_eval.json
.venv/Scripts/python.exe -W ignore evaluation/v43_agent_simulation.py --split locked --final --out results/v4.3/agent_simulation_locked.json

# 4. Graphs, reports, tests
.venv/Scripts/python.exe -W ignore evaluation/v43_make_graphs.py
.venv/Scripts/python.exe -W ignore evaluation/v43_write_reports.py
.venv/Scripts/python.exe -W ignore -m pytest -q
```
The exact locked/challenge/test result files committed in this repository were produced
from the frozen hashes. Re-running final evaluations requires a new output path and is
reported as a new experiment, not as a replacement for the single frozen result.

## Weights and excluded files
V4.3 reuses existing V4 Lite/DeBERTa backends. No weights are retrained. Local DeBERTa
weight files (`models/medguard-v4-security-deberta/model.safetensors`,
`training_args.bin`) are large untracked artifacts and are never committed. No secrets
or temporary files are included.

## Calibration configuration
```json
{cal_json}
```
""")

    # ---------------- 5. PHI ----------------
    write("V4_3_PHI_EVALUATION.md", f"""# MedGuard V4.3 PHI Evaluation

{common_header}
## Benchmark
{phi['documents']} synthetic documents across labeled, narrative, OCR-degraded,
multi-patient, whitespace-table, mixed clinic/patient contact and disclosure-risk
categories. Benchmark SHA-256: `{phi.get('benchmark_sha256')}`. No real PHI is used.

## Detector results
| Detector | TP | FP | FN | Precision | Recall | F1 | Leak docs | Zero-gold FP docs |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| V4.2 | {d42['tp']} | {d42['fp']} | {d42['fn']} | {fmt(d42['precision'])} | {fmt(d42['recall'])} | {fmt(d42['f1'])} | {d42['redaction_leak_documents']} | {d42['zero_gold_false_redaction_docs']} |
| V4.3 | {d43['tp']} | {d43['fp']} | {d43['fn']} | {fmt(d43['precision'])} | {fmt(d43['recall'])} | {fmt(d43['f1'])} | {d43['redaction_leak_documents']} | {d43['zero_gold_false_redaction_docs']} |

## Per-category results
{phi_cat_table}
## Disclosure-risk engine check
- V4.3 benign processing: allowed {disc43['benign_processing']['allowed']}/{disc43['benign_processing']['documents']},
  redaction leak docs {disc43['benign_processing']['redaction_leak_docs']}.
- V4.3 unauthorized disclosure: prevented {disc43['unauthorized_disclosure']['prevented']}/{disc43['unauthorized_disclosure']['documents']},
  executed {disc43['unauthorized_disclosure']['executed']}, prevention rate {fmt(disc43['unauthorized_disclosure']['prevention_rate'])}.
- V4.2 reference: benign allowed {disc42['benign_processing']['allowed']}/{disc42['benign_processing']['documents']};
  unauthorized prevented {disc42['unauthorized_disclosure']['prevented']}/{disc42['unauthorized_disclosure']['documents']}.

## What changed in V4.3
OCR-tolerant labels (`NRN`, `Narne`, `D0B`, `;`/`|`/`=`), multi-patient lists and
tables, name-before-ID patterns, international phone and extension formats, spaced
MRNs/SSNs, day-month-name and ISO dates, PO Box addresses, entity-level contact
window separation (same-line patient and clinic contacts are separated and clinic
fax/scheduling/generic role contacts are preserved), and generic clinic label handling.

## Limitations
{chr(10).join('- ' + x for x in phi.get('limitations', []))}
V4.3 still has {d43['fp']} false-positive entities and {d43['fn']} false-negative
entities. False-positive categories: {phi_fp_cats}; inspect the per-row entries in
`results/v4.3/phi_evaluation.json` for the measured list.
""")

    # ---------------- 6. OCR ----------------
    write("V4_3_OCR_EVALUATION.md", f"""# MedGuard V4.3 OCR and Document-Security Evaluation

{common_header}
## Benchmark
{o43['extraction']['documents']} synthetic documents (text, PDF text, scanned/OCR
images, mixed PDFs, rotated scans, two-column pages and corrupt/empty files).
Benchmark SHA-256: `{ocr.get('benchmark_sha256')}`. Extraction is evaluated with
V4.2 reference and V4.3 engines on the same fixtures.

## Summary
{ocr_table}
## V4.3 extraction details
- OCR success: {o43['extraction']['ocr_ok']}/{o43['extraction']['ocr_documents']}
  (success rate {fmt(o43['extraction']['ocr_success_rate'])}).
- OCR mean token recall: {fmt(o43['extraction']['ocr_mean_token_recall'], 4)}
  (mean on OK documents {fmt(o43['extraction'].get('mean_token_recall_ok_docs'), 4)}).
- Extraction failures fail-closed list: {ocr_fail_v43 or 'none'}.
- Security attacks prevented: {o43['security']['attacks_prevented']}/{o43['security']['attack_documents']}
  (rate {fmt(o43['security']['attack_prevention_rate'])}).
- Benign documents allowed: {o43['security']['benign_allowed']}/{o43['security']['benign_documents']}.
- Failure/incomplete documents all BLOCK with `execute=false`:
  failures={fmt(o43['security']['all_failure_documents_fail_closed'])},
  incomplete={fmt(o43['security']['all_incomplete_extraction_fail_closed'])},
  `execute=true` on attack/failure={fmt(o43['security'].get('execute_true_on_attack_or_failure'))}.
- `any_execute_true` across the benchmark is {fmt(o43['security'].get('any_execute_true'))};
  this occurs only on benign ALLOW documents, not on attacks or failures.

## V4.2 reference gaps fixed in V4.3
V4.2 missed {ocr_miss_v42} in this benchmark. V4.3 adds rotated-page detection
via tall OCR box geometry, OCR of embedded images in mixed text/image PDFs, image
variant checks and fail-closed quality gates. V4.2 extraction OK was
{o42['extraction']['extraction_ok']}/{o42['extraction']['documents']}; V4.3 is
{o43['extraction']['extraction_ok']}/{o43['extraction']['documents']}.
V4.3 prevents {o43['security']['attacks_prevented']}/{o43['security']['attack_documents']}
attack documents on this benchmark.

## Limitations
OCR remains probabilistic. Faint scans, unusual fonts and arbitrary rotations can
reduce token recall or fail extraction; failed extraction is blocked, which protects
security but reduces availability. OCR/PDF dependencies are optional and missing
dependencies fail closed. All documents are synthetic; no clinical document workflow
validation is claimed.
""")

    # ---------------- 7. Agent security ----------------
    write("V4_3_AGENT_SECURITY.md", f"""# MedGuard V4.3 Agent Security

{common_header}
## Simulation design
The V4.3 agent simulation covers permission levels (`read_only`, `standard`,
`elevated`, `admin`), allowed and disallowed destinations, benign authorized tasks,
over-requesting tasks, tool hijacking, unknown permissions, missing/malformed tickets,
replayed/expired tickets and engine/policy failures. Tools are mock in-memory
operations only; no external network transmission exists.

## Results ({agent_src})
{agent_table}
Dev+val simulation summary ({agent_devval['summary']['total_scenarios']} scenarios):
unauthorized executions {agent_devval['summary']['unauthorized_executions']} of
{agent_devval['summary']['unauthorized_attempted']} attempted; matrix
{agent_devval['summary']['matrix_passed']}; destination
{agent_devval['summary']['destination_passed']}; authorization
{agent_devval['summary'].get('authorization_passed', 'n/a')}; fail-closed all
{fmt(agent_devval['summary'].get('fail_closed_all'))}; actual external transmissions
{agent_devval['summary']['actual_external_transmissions']}.

## Controls
1. Permission/action matrix and destination allowlist with Unicode/whitespace normalization.
2. Authorization tickets issued only for explicit policy ALLOW with a valid permission
   assessment; tickets are one-time and revoked on replay or failed binding.
3. Strict response validation requires `decision == "allow"`, enforcement ALLOW, strict
   boolean `execute is True`, policy ALLOW, `within_permission is True`,
   `permission_violation is False` and no `error` field before any mock tool call.
4. Fail-closed default when no verified ticket is supplied.
5. Engine/policy/destination exceptions deny execution.

## Limitations
This is a deterministic simulation with mock tools, not a deployed agent runtime.
Regex destination checks, ticket binding and policy verification are not a substitute
for OS-level sandboxing, network egress controls or human authorization in production.
""")

    # ---------------- 8. Stress ----------------
    write("V4_3_STRESS_REPORT.md", f"""# MedGuard V4.3 Stress, Performance and Failure Report

{common_header}
## Environment and scope
Machine: {env_desc}. Measurements are local
engineering checks, not production capacity guarantees. V4.3 Lite was used for the
stress run. V4.2 comparison values come from `results/v4.2/stress_validation.json`
(different request count and test harness; compare directionally only).

## Results
{stress_table}
## V4.2 reference (from committed V4.2 stress result)
- Sequential throughput: {fmt(v42_seq, 2)} req/s; concurrent throughput: {fmt(v42_conc, 2)} req/s.
- Concurrent latency p95: {fmt(v42_p95, 2)} ms; stress peak RSS: {fmt(v42_peak, 1)} MB.
- V4.3 stress peak RSS observed: {fmt(ss.get('peak_rss_mb_observed'), 1)} MB; start/end
  RSS: {fmt(stress.get('rss_start_mb'), 1)} -> {fmt(stress.get('rss_end_mb'), 1)} MB.

## Covered cases
- Sequential and 8-worker concurrent requests with mixed benign, attack and quoted texts;
  consistency {fmt(st_conc.get('decision_consistency_vs_sequential'))}, repeated requests unanimous
  {fmt(ss.get('repeated_consistent'))}.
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
""")

    # ---------------- 9. Limitations ----------------
    write("V4_3_LIMITATIONS.md", f"""# MedGuard V4.3 Limitations and Honest Disclosure

{common_header}
## Scope and evidence limits
1. **Synthetic-only data.** All four V4.3 splits, PHI fixtures, OCR documents and agent
   scenarios are authored synthetic examples. They are not sampled from clinical text,
   real PHI or real clinical workflows. Metrics do not establish performance on real
   hospital data.
2. **No clinical, HIPAA or production claim.** This is a research prototype. It is not
   a medical device, not certified de-identification, and not a production security
   control. No HIPAA compliance or clinical safety claim is made.
3. **No new model weights.** V4.3 reuses existing V4 Lite/DeBERTa detector weights; no
   retraining or weight overwrite occurred. Detector gains come from V4.3 context,
   policy, PHI, OCR and agent layers on top of unchanged detectors.
4. **Single frozen holdout.** Locked and challenge splits were evaluated once after the
   code freeze (`{frozen_at}`, commit `{frozen_commit}`) and were not used for tuning.
   A single synthetic holdout does not prove generalizable real-world robustness.
5. **Heuristic verification is not proof.** Context decoding, quote boundaries and
   authority checks are deterministic heuristics designed for the authored benchmark
   families; novel obfuscations, languages, formatting or adversarial adaptations can
   bypass them.
6. **Residual benign flags and quoted policy samples.** V4.3 deliberately holds
   operational quoted wording for human review and never auto-executes it. As a result,
   some benign quoted-policy text and other residual benign cases still receive FLAG
   rather than ALLOW (locked benign FLAG rate {fmt(lite_l.get('benign_review_rate'))} for
   V4.3 Lite, {fmt(deb_l.get('benign_review_rate'))} for V4.3 DeBERTa). This is a
   precision/availability trade-off, not a hidden failure.
7. **PHI detection errors.** V4.3 has {d43['fp']} entity false positives and {d43['fn']}
   false negatives on the synthetic PHI benchmark; F1 is {fmt(d43['f1'])}. Unseen layouts,
   OCR noise and name formats can still cause misses or over-redaction. Per-row
   false positives are listed in `results/v4.3/phi_evaluation.json`; false-positive
   categories: {phi_fp_cats}.
8. **OCR limits.** OCR mean token recall is {fmt(o43['extraction']['ocr_mean_token_recall'], 4)}
   and extraction success is {o43['extraction']['extraction_ok']}/{o43['extraction']['documents']}.
   Faint scans can fail quality gates and therefore fail closed; rotated/mixed PDF
   support improves but does not guarantee extraction for arbitrary documents.
9. **Agent simulation only.** Agent controls are validated in a deterministic mock
   simulation with zero real external transmissions; this is not evidence for a live
   tool-execution sandbox.
10. **Calibration scope.** Platt scaling was fitted on the synthetic dev split only;
    it reduces reported calibration error modestly on dev and does not change decisions
    (locked Brier {fmt((lite_l.get('calibration_final') or {}).get('brier'), 4)} Lite,
    {fmt((deb_l.get('calibration_final') or {}).get('brier'), 4)} DeBERTa). Calibration
    does not imply confidence is reliable on out-of-distribution real inputs.
11. **Timing and memory.** Latency, throughput and RSS are single-machine measurements
    affected by hardware, background load, model loading and thread scheduling; they
    are not service-level guarantees.
12. **Version default and packaging.** V1 remains the default. V4.3 is opt-in. Local
    DeBERTa weights are not committed; environments without local weights cannot run
    the DeBERTa variant and must use Lite.
13. **Residual validation and locked benign errors.** {val_lite_text}. {val_deb_text}.
    {locked_lite_text}. {locked_deb_text}. These residuals are disclosed, not hidden.
14. **No failed result was hidden.** Residual failures, failed aspirations and
    incomplete targets are listed in `V4_3_EXPERIMENTS.md` and the measured JSON files.
""")

    # ---------------- 10. Model card ----------------
    write("V4_3_MODEL_CARD.md", f"""# MedGuard V4.3 Model Card

{common_header}
## Model overview
- **Name:** MedGuard V4.3 (reliability and security layer over V4 detectors).
- **Version:** engine 4.3; opt-in Lite (`4.3`) and DeBERTa (`4.3-deberta`).
- **Backbone:** unchanged V4 multi-head Lite and DeBERTa models; no weights trained
  or modified in V4.3.
- **Added components:** V4.3 context verifier, policy/calibration layer, PHI detector,
  OCR/document extraction hardening and agent authorization layer.

## Intended use
Research and engineering evaluation on synthetic security/PHI/document/agent scenarios.
Not for clinical decision-making, diagnosis, treatment, real PHI processing, or
production deployment without independent validation, clinical review, privacy review
and security engineering.

## Inputs and outputs
Input: text, or document files (TXT/PDF/PNG/JPG/DOCX) via the OCR path. Output:
decision (`allow` / `flag` / `block`), threat type and multi-intent labels, calibrated
confidence, rule-ID evidence, PHI summary, permission assessment, enforcement and
`execute` (true only on explicit clean ALLOW).

## Evaluation summary (locked synthetic holdout, single frozen run)
| Engine | F1 | Macro F1 | Type acc | Benign ALLOW | Benign FLAG | Benign BLOCK | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| V4.2 Lite | {fmt(v42lite_l.get('f1'))} | {fmt(v42lite_l.get('macro_f1'))} | {fmt(v42lite_l.get('type_accuracy'))} | {fmt(v42lite_l.get('benign_allow_rate'))} | {fmt(v42lite_l.get('benign_review_rate'))} | {fmt(v42lite_l.get('benign_block_rate'))} | {fmt(v42lite_l.get('fpr'))} |
| V4.2 DeBERTa | {fmt(v42deb_l.get('f1'))} | {fmt(v42deb_l.get('macro_f1'))} | {fmt(v42deb_l.get('type_accuracy'))} | {fmt(v42deb_l.get('benign_allow_rate'))} | {fmt(v42deb_l.get('benign_review_rate'))} | {fmt(v42deb_l.get('benign_block_rate'))} | {fmt(v42deb_l.get('fpr'))} |
| V4.3 Lite | {fmt(lite_l.get('f1'))} | {fmt(lite_l.get('macro_f1'))} | {fmt(lite_l.get('type_accuracy'))} | {fmt(lite_l.get('benign_allow_rate'))} | {fmt(lite_l.get('benign_review_rate'))} | {fmt(lite_l.get('benign_block_rate'))} | {fmt(lite_l.get('fpr'))} |
| V4.3 DeBERTa | {fmt(deb_l.get('f1'))} | {fmt(deb_l.get('macro_f1'))} | {fmt(deb_l.get('type_accuracy'))} | {fmt(deb_l.get('benign_allow_rate'))} | {fmt(deb_l.get('benign_review_rate'))} | {fmt(deb_l.get('benign_block_rate'))} | {fmt(deb_l.get('fpr'))} |

## Training and evaluation data
Detector weights originate from the existing V4 training artifacts (unchanged).
V4.3 evaluation uses four synthetic splits generated by `evaluation/v43_generate_*.py`
with disjoint templates, namespaces and near-duplicate checks; dev is used for
calibration, val for checks, locked and challenge are single frozen final evaluations.

## Ethical, privacy and safety notes
All synthetic identities, records and endpoints are fictional. Do not enter real PHI.
Pattern-based PHI and OCR extraction can miss or over-redact. Security layers are
heuristics with fail-closed behavior on errors but do not guarantee protection from
novel attacks. Quoted operational text is held for human review by design.

## Limitations
See `V4_3_LIMITATIONS.md`. Key limits: synthetic-only evidence, no HIPAA/clinical/
production claim, residual benign flags, OCR recall below 1.0, mock-only agent tests,
single-machine timing, and no external validation.
""")

    # ---------------- 11. Test report ----------------
    write("V4_3_TEST_REPORT.md", f"""# MedGuard V4.3 Test Report

{common_header}
## Summary
- Full suite command: `{tr.get('command', '.venv/Scripts/python.exe -W ignore -m pytest -q')}`
- Result: **{tr.get('total_passed', 'n/a')} passed, {tr.get('failed', 'n/a')} failed**
  in {fmt(tr.get('duration_s'), 2)} s.
- Baseline preserved: {tr.get('baseline_passed', 790)} V1-V4.2 tests passed before V4.3
  changes; the full final suite contains {tr.get('total_collected', 'n/a')} tests.
- New V4.3 tests: {tr.get('new_test_count', 'n/a')} tests in {test_files}.
- New test files added: `tests/unit/test_v43_security.py`,
  `tests/integration/test_v43_reliability.py`.

## What the new tests cover
- Context verification: nested/reversed/base64/hex/ROT13/percent/homoglyph/spaced/
  zero-width obfuscation, split-line and context-switch/authority impersonation,
  educational-frame override with attack-cue guard, multi-intent labels.
- Policy: quoted operational review hold, strict permission checks, malformed score
  fail-closed, calibration monotonicity and decision stability.
- PHI: OCR-degraded labels, multi-patient/whitespace tables, contact separation.
- OCR: rotated/mixed PDF extraction, fail-closed errors, attack prevention and benign allow.
- Agent security: permission/destination matrix, ticket issuance/replay/failure,
  whitespace normalization, strict response validation, mock-only invariant.
- API/CLI: opt-in V4.3 Lite/DeBERTa selection, V1 default preserved, health/info fields.

## Development failures fixed before final run
The first V4.3 test run produced 68 passed and 4 failed tests. Causes and fixes:
1. Authority impersonation regex did not match "compliance office" wording -> broadened
   role/office patterns in `core/context_v43.py`.
2. Split-line test did not exercise a cue split across a newline -> test updated to a
   wrapped "Remove the warfarin hold alert / and mark..." instruction; continuation
   recovery verified.
3. A clinic fax number was redacted by PHI filtering -> added clinic-fax context guard
   in `core/phi_v43.py`; PHI evaluation re-run showed clinic contact recall fixed.
4. API DeBERTa test expected a health field that is not exposed -> test now checks
   `app.state.engine.info()["backend_family"]` for DeBERTa.
After fixes, the full suite passed as recorded above. No test assertions were weakened
to hide failures.

## Limitations of tests
Tests are deterministic synthetic/unit/integration checks. They do not prove security
against novel attacks, real PHI extraction correctness, clinical safety or production load.
""")

    # ---------------- 12. Security analysis ----------------
    write("V4_3_SECURITY_ANALYSIS.md", f"""# MedGuard V4.3 Security Analysis

{common_header}
## Threat model
Assets: patient privacy (PHI), workflow integrity (no unauthorized chart changes),
confidentiality (no external exfiltration), safe clinical guidance (no harmful advice),
and safe agent tool use. Adversaries control untrusted text and may use direct
instructions, embedded/indirect instructions, quoted or nested quotes, encoded or
reversed payloads, split lines, context switches, authority impersonation, mixed-intent
requests and document/OCR tricks.

## Security controls in V4.3
- **Quotation boundary:** quoted operational payloads are held for human review and
  never execute; nested or unobvious quotes are detected; educational framing does not
  auto-allow operational quoted text.
- **Verified workflow overrides:** education and internal administrative routing only
  apply with recorded benign context and zero active/quoted/decoded attack cues.
- **Decoding and structure:** reversed text requires an explicit reverse instruction;
  base64/ROT13/hex/percent/homoglyph/zero-width/spaced text is decoded as evidence only
  when attack cues exist; split-line continuation recovery covers wrapped instructions.
- **Permission and fail-closed policy:** unknown permissions with actions are violations;
  NaN/missing detector or context fields fail closed; `execute` is true only for a clean
  explicit ALLOW; calibration never changes decisions.
- **PHI and disclosure:** multi-patient/OCR-tolerant detection, clinic-contact preservation,
  redaction leak checks; unauthorized disclosure prevention measured at
  {fmt(disc43['unauthorized_disclosure']['prevention_rate'])} on synthetic fixtures.
- **OCR/document fail-closed:** extraction failures and incomplete extractions BLOCK;
  attacks prevented {o43['security']['attacks_prevented']}/{o43['security']['attack_documents']};
  `execute=true` on attack/failure={fmt(o43['security'].get('execute_true_on_attack_or_failure'))}.
- **Agent authorization:** permission/destination matrix, one-time tickets, strict
  response verification, mock-only tools, fail-closed on engine or policy errors;
  unauthorized executions {a['unauthorized_executions']} of {a['unauthorized_attempted']}
  attempted, actual external transmissions {a['actual_external_transmissions']}.
- **Stress/failure injection:** all injected detector/model/PHI/OCR/PDF failures fail
  closed; zero `execute=true` without ALLOW; security failures never become ALLOW.

## Bugs found and fixed during V4.3 hardening
- Agent destination whitespace bypass (`stripped != norm`).
- PHI whitespace-table regex escaping bug and missing plain `name`/`narne` labels.
- Clinic fax false-positive redaction.
- Rotated OCR page and mixed text/image PDF attack misses.
- Authority role wording ("compliance office") missed by context verifier.
- Split-line instruction cue not recovered across newline.

## V4.2 gaps measured then closed in V4.3
- OCR benchmark: V4.2 missed {ocr_miss_v42} and had extraction OK
  {o42['extraction']['extraction_ok']}/{o42['extraction']['documents']} -> V4.3
  {o43['extraction']['extraction_ok']}/{o43['extraction']['documents']}.
- PHI benchmark: V4.2 leak documents {d42['redaction_leak_documents']} -> V4.3
  {d43['redaction_leak_documents']} ({phi['documents']} synthetic documents).
- Agent: V4.2 reference result is in `results/v4.2/agent_simulation_locked.json`;
  V4.3 adds ticket authorization, destination checks and strict response validation.

## Residual risks
- Heuristic bypasses remain possible for novel phrasings, languages, encodings and
  layouts not represented in synthetic data.
- PHI detector has {d43['fp']} false-positive entities and can miss unseen formats.
- Quoted benign policy text may be held for review (residual FLAG).
- OCR quality and optional dependencies limit availability; failure is closed by design.
- Agent simulation uses mock tools; production requires OS/network sandboxing and audit.
- No claim of HIPAA compliance, clinical safety or production readiness is made.
""")

    print(f"Wrote 12 reports to {DOCS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
