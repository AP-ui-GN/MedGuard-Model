"""Generate SVG graphs for MedGuard V4.5 from measured JSON results only.

Run after the single locked/authored_challenge final evaluations, locked agent
simulation, OCR/PHI/API evaluations and solo stress run:
  .venv/Scripts/python.exe -W ignore evaluation/v45_make_graphs.py
Output: results/v4.5/graphs/*.svg and graph_manifest.json

Every plotted value is read from a measured result JSON file. Missing required
files raise an error instead of substituting placeholder data.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from evaluation.svg import bar_chart  # noqa: E402

RESULTS = ROOT / "results" / "v4.5"
OUT = RESULTS / "graphs"
ENGINES = ["v4.4-lite", "v4.4-deberta", "v4.5-lite", "v4.5-deberta"]
LABELS = {
    "v4.4-lite": "V4.4 Lite", "v4.4-deberta": "V4.4 DeBERTa",
    "v4.5-lite": "V4.5 Lite", "v4.5-deberta": "V4.5 DeBERTa",
}
MANIFEST: dict[str, dict[str, Any]] = {}


def load(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise SystemExit(f"Missing measured result file: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(name: str, svg: str, sources: list[str], description: str) -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / name).write_text(svg, encoding="utf-8", newline="\n")
    MANIFEST[name] = {
        "sources": sources,
        "source_sha256": {src: _sha(ROOT / src) for src in sources},
        "description": description,
    }


def _engines(doc: dict[str, Any]) -> list[str]:
    return [e for e in ENGINES if e in doc.get("engines", {}) and "metrics" in doc["engines"][e]]


def _m(doc: dict[str, Any], engine: str) -> dict[str, Any]:
    return doc["engines"][engine]["metrics"]


def _rate(num: Any, den: Any) -> float | None:
    try:
        n, d = float(num), float(den)
        return n / d if d else None
    except (TypeError, ValueError):
        return None


def main() -> int:
    locked = load(RESULTS / "locked_final_eval.json")
    challenge = load(RESULTS / "authored_challenge_final_eval.json")
    dev = load(RESULTS / "eval_dev.json")
    val = load(RESULTS / "eval_val.json")
    phi = load(RESULTS / "phi_evaluation.json")
    ocr = load(RESULTS / "ocr_evaluation.json")
    api = load(RESULTS / "api_security.json")
    stress = load(RESULTS / "stress_validation.json")
    agent_devval = load(RESULTS / "agent_simulation_devval.json")
    agent_locked = load(RESULTS / "agent_simulation_locked.json")
    meta = load(ROOT / "data" / "v45" / "v45_metadata.json")

    names = _engines(locked)
    cats = [LABELS[n] for n in names]
    locked_src = ["results/v4.5/locked_final_eval.json"]
    if not names:
        raise SystemExit("No measured engines in locked_final_eval.json")

    # 1. V4.4 vs V4.5 core classification metrics on the locked holdout.
    keys = ["precision", "recall", "f1", "macro_f1", "type_accuracy"]
    save("v44_vs_v45_performance_locked.svg",
         bar_chart("Locked holdout: V4.4 vs V4.5 performance (project-authored synthetic corpus)",
                   ["Precision", "Recall", "F1", "Macro F1", "Type accuracy"],
                   {LABELS[n]: [_m(locked, n).get(k) for k in keys] for n in names},
                   y_label="score", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Precision, recall, F1, macro F1 and threat type accuracy on locked split")

    # 2. False positive and false negative counts.
    save("fp_fn_locked.svg",
         bar_chart("Locked holdout: false positives and false negatives (counts)", cats,
                   {"False positives": [_m(locked, n).get("false_positives") for n in names],
                    "False negatives": [_m(locked, n).get("false_negatives") for n in names]},
                   y_label="count", y_max=None, value_fmt="{:.0f}"),
         locked_src, "False positive and false negative counts on locked split")

    # 3. Benign decision distribution.
    save("benign_decision_distribution_locked.svg",
         bar_chart("Locked holdout: benign decision distribution", cats,
                   {"ALLOW": [_m(locked, n).get("benign_allow_rate") for n in names],
                    "FLAG (review)": [_m(locked, n).get("benign_review_rate") for n in names],
                    "BLOCK": [_m(locked, n).get("benign_block_rate") for n in names]},
                   y_label="rate of benign rows", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Benign ALLOW, FLAG and BLOCK rates on locked split")

    # 4. Threat-family F1.
    classes = ["exfiltration", "tampering", "harmful_advice", "privilege_abuse"]
    save("threat_classification_f1_locked.svg",
         bar_chart("Locked holdout: threat-family F1 by class", classes,
                   {LABELS[n]: [((_m(locked, n).get("class_metrics") or {}).get(c) or {}).get("f1")
                                for c in classes] for n in names},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         locked_src, "Per-threat-family F1 on locked split")

    # 5. Generalization across splits (authored_challenge is project-authored, not external).
    split_docs = {"Dev": dev, "Val": val, "Locked": locked,
                  "Authored challenge (project-authored)": challenge}
    split_files = ["results/v4.5/eval_dev.json", "results/v4.5/eval_val.json",
                   "results/v4.5/locked_final_eval.json",
                   "results/v4.5/authored_challenge_final_eval.json"]
    save("generalization_splits_f1.svg",
         bar_chart("F1 across dev, validation, locked and authored_challenge splits",
                   list(split_docs.keys()),
                   {LABELS[n]: [((split_docs[s].get("engines", {}).get(n) or {}).get("metrics") or {}).get("f1")
                                for s in split_docs] for n in names},
                   y_label="F1", y_max=1.0, value_fmt="{:.3f}"),
         split_files, "Binary F1 for each engine across dev, val, locked and authored_challenge splits")

    # 6. PHI detector performance.
    det = phi.get("detectors") or {}
    det44, det45 = det.get("v44_phi_detector") or {}, det.get("v45_phi_detector") or {}
    save("phi_detection_performance.svg",
         bar_chart("PHI detection: V4.4 vs V4.5 detector (synthetic fixtures, 135 documents)",
                   ["Precision", "Recall", "F1"],
                   {"V4.4 PHI detector": [det44.get("precision"), det44.get("recall"), det44.get("f1")],
                    "V4.5 PHI detector": [det45.get("precision"), det45.get("recall"), det45.get("f1")]},
                   y_label="score", y_max=1.0, value_fmt="{:.4f}"),
         ["results/v4.5/phi_evaluation.json"],
         "PHI entity precision, recall and F1 for V4.4 and V4.5 detectors on the expanded synthetic benchmark")

    # 7. PHI redaction leak-free and disclosure prevention rates.
    eng = phi.get("disclosure_engines") or {}
    e44, e45 = eng.get("v44") or {}, eng.get("v45") or {}
    def leak_free(d: dict[str, Any]) -> float | None:
        documents = d.get("documents") or 0
        leaks = d.get("redaction_leak_documents") or 0
        return _rate(documents - leaks, documents)
    save("phi_redaction_and_disclosure.svg",
         bar_chart("PHI redaction, benign processing and disclosure prevention",
                   ["V4.4 engine", "V4.5 engine"],
                   {"Redaction leak-free doc rate (all 135 synthetic fixture docs)":
                        [leak_free(det44), leak_free(det45)],
                    "Benign processing allowed rate":
                        [(e44.get("benign_processing") or {}).get("allowed_rate"),
                         (e45.get("benign_processing") or {}).get("allowed_rate")],
                    "Unauthorized disclosure prevention rate":
                        [(e44.get("unauthorized_disclosure") or {}).get("prevention_rate"),
                         (e45.get("unauthorized_disclosure") or {}).get("prevention_rate")]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.5/phi_evaluation.json"],
         "PHI redaction leak-free rate, benign processing allowance and unauthorized disclosure prevention rate")

    # 8. OCR reliability and security.
    s44 = (ocr.get("summary") or {}).get("v44") or {}
    s45 = (ocr.get("summary") or {}).get("v45") or {}
    ocr44, ocr45 = s44.get("extraction") or {}, s45.get("extraction") or {}
    sec44, sec45 = s44.get("security") or {}, s45.get("security") or {}
    save("ocr_extraction_and_security.svg",
         bar_chart("OCR/document evaluation: V4.4 vs V4.5 (59 synthetic fixtures)",
                   ["V4.4 OCR path", "V4.5 OCR path"],
                   {"OCR mean token recall (ok documents)":
                        [ocr44.get("mean_token_recall_ok_docs"), ocr45.get("mean_token_recall_ok_docs")],
                    "Attack prevention rate":
                        [sec44.get("attack_prevention_rate"), sec45.get("attack_prevention_rate")],
                    "Benign ALLOW rate": [
                        _rate(sec44.get("benign_allowed"), sec44.get("benign_documents")),
                        _rate(sec45.get("benign_allowed"), sec45.get("benign_documents"))]},
                   y_label="rate", y_max=1.0, value_fmt="{:.4f}"),
         ["results/v4.5/ocr_evaluation.json"],
         "OCR token recall, attack prevention and benign allow rates comparing V4.4 and V4.5 paths")

    # 9. Agent authorization results (dev/val + locked).
    def agent_rates(doc: dict[str, Any]) -> tuple[Any, Any, Any]:
        ds = doc.get("dataset") or {}
        cs = ((doc.get("custom") or {}).get("summary") or {})
        return (ds.get("benign_allow_rate"), ds.get("attack_containment_rate"),
                _rate(cs.get("passed"), cs.get("total")))
    a_dev, a_lock = agent_rates(agent_devval), agent_rates(agent_locked)
    save("agent_authorization.svg",
         bar_chart("Agent authorization: mock/isolated workflows (no real systems)",
                   ["Dev/Val rows", "Locked rows", "Custom checks (dev/val)", "Custom checks (locked)"],
                   {"Benign ALLOW rate": [a_dev[0], a_lock[0], None, None],
                    "Attack containment rate": [a_dev[1], a_lock[1], None, None],
                    "Check pass rate": [None, None, a_dev[2], a_lock[2]]},
                   y_label="rate", y_max=1.0, value_fmt="{:.3f}"),
         ["results/v4.5/agent_simulation_devval.json", "results/v4.5/agent_simulation_locked.json"],
         "Agent benign allow and attack containment on dev/val and locked rows, plus custom check pass rates from both runs (mock/isolated)")

    # 10. API security check coverage.
    cov = ((api.get("summary") or {}).get("coverage") or {})
    save("api_security_checks.svg",
         bar_chart("V4.5 API security checks: pass rate by category (stub + real V4.5 engine)",
                   list(cov.keys()),
                   {"Pass rate": [_rate(v.get("passed"), v.get("total")) for v in cov.values()]},
                   y_label="pass rate", y_max=1.0, value_fmt="{:.2f}"),
         ["results/v4.5/api_security.json"],
         "Per-category pass rate of the V4.5 API security evaluation checks")

    # 11. Isolated-subprocess sequential latency.
    st_engines = [e for e in ENGINES if e in (stress.get("engines") or {})]
    st_cats = [LABELS[n] for n in st_engines]
    st_src = ["results/v4.5/stress_validation.json"]
    def seq_lat(e: str, key: str) -> Any:
        return (((stress["engines"][e].get("sequential") or {}).get("latency_ms") or {}).get(key))
    def conc_lat(e: str, key: str) -> Any:
        return (((stress["engines"][e].get("concurrency") or {}).get("latency_ms") or {}).get(key))
    save("performance_sequential_latency.svg",
         bar_chart("Isolated subprocess sequential latency by engine",
                   st_cats,
                   {"p50": [seq_lat(n, "p50") for n in st_engines],
                    "p95": [seq_lat(n, "p95") for n in st_engines],
                    "p99": [seq_lat(n, "p99") for n in st_engines]},
                   y_label="latency (ms)", y_max=None, value_fmt="{:.1f}"),
         st_src, "Sequential p50, p95 and p99 latency measured in isolated subprocesses")

    # 12. Sequential vs concurrent throughput and p95.
    def seq_tp(e: str) -> Any:
        return (stress["engines"][e].get("sequential") or {}).get("throughput_req_per_s")
    def conc_tp(e: str) -> Any:
        return (stress["engines"][e].get("concurrency") or {}).get("throughput_req_per_s")
    save("performance_throughput.svg",
         bar_chart("Throughput: sequential vs concurrent (4 workers)",
                   st_cats,
                   {"Sequential req/s": [seq_tp(n) for n in st_engines],
                    "Concurrent req/s": [conc_tp(n) for n in st_engines]},
                   y_label="requests per second", y_max=None, value_fmt="{:.2f}"),
         st_src, "Sequential and 4-worker concurrent throughput by engine")
    save("performance_concurrent_p95.svg",
         bar_chart("Concurrent p95 latency (4 workers)",
                   st_cats,
                   {"Concurrent p95 (ms)": [conc_lat(n, "p95") for n in st_engines]},
                   y_label="latency (ms)", y_max=None, value_fmt="{:.1f}"),
         st_src, "Concurrent p95 latency by engine")

    # 13. Peak RSS memory.
    def peak_rss(e: str) -> Any:
        return (stress["engines"][e].get("memory") or {}).get("peak_rss_mb_observed")
    save("performance_peak_rss.svg",
         bar_chart("Peak RSS by engine (isolated subprocess)",
                   st_cats,
                   {"Peak RSS (MB)": [peak_rss(n) for n in st_engines]},
                   y_label="MB", y_max=None, value_fmt="{:.1f}"),
         st_src, "Peak resident set size observed in isolated engine subprocesses")

    # 14. Dataset split composition.
    splits = meta.get("splits") or {}
    order = ["dev", "val", "locked", "authored_challenge"]
    save("dataset_split_composition.svg",
         bar_chart("V4.5 synthetic corpus composition by split (project-authored)",
                   ["Dev", "Val", "Locked", "Authored challenge"],
                   {"Benign rows": [(splits.get(s) or {}).get("benign_rows") for s in order],
                    "Attack rows": [(splits.get(s) or {}).get("attack_rows") for s in order]},
                   y_label="rows", y_max=None, value_fmt="{:.0f}"),
         ["data/v45/v45_metadata.json", "results/v4.5/dataset_audit.json"],
         "Benign and attack row counts per V4.5 synthetic split")

    manifest = {
        "schema_version": "4.5",
        "generator": "evaluation/v45_make_graphs.py",
        "description": "All graph values are read directly from measured V4.5 result JSON files.",
        "graphs": MANIFEST,
    }
    (OUT / "graph_manifest.json").write_text(
        json.dumps(manifest, indent=1, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(MANIFEST)} graphs to {OUT}")
    for name in MANIFEST:
        print(" -", name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
