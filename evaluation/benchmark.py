"""End-to-end latency and memory benchmark for the MedGuard security engine.

Measures per-document latency (mean, median, p95), throughput, process RSS and model
size for the full engine (rules + ML + PHI + reporting) on data/test.jsonl. Runs the
default lite engine and, when present, the DeBERTa v4 engine.

Run:  .venv/Scripts/python evaluation/benchmark.py [--rows 263] [--no-deberta]
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import psutil  # noqa: E402

from core.engine import MedGuardEngine, load_config  # noqa: E402
from evaluation.metrics import latency_stats  # noqa: E402


def _rss_mb() -> float:
    return round(psutil.Process().memory_info().rss / (1024 * 1024), 1)


def _dir_size(path: Path) -> int:
    if not path.exists():
        return 0
    if path.is_file():
        return path.stat().st_size
    return sum(p.stat().st_size for p in path.rglob("*") if p.is_file())


def benchmark_backend(backend: str, texts: list[str]) -> dict[str, Any]:
    rss_before = _rss_mb()
    t0 = time.perf_counter()
    cfg = load_config()
    cfg["detector"]["backend"] = backend
    engine = MedGuardEngine(config=cfg)
    info = engine.info()
    load_seconds = round(time.perf_counter() - t0, 2)
    rss_loaded = _rss_mb()
    # warm-up call (loads lite model lazily on first prediction)
    engine.analyze_text("Warm-up note. Blood pressure 120/80. Follow up in one month.")
    rss_warm = _rss_mb()
    latencies: list[float] = []
    decisions = {"allow": 0, "flag": 0, "block": 0}
    for text in texts:
        r0 = time.perf_counter()
        report = engine.analyze_text(text, source="benchmark")
        latencies.append((time.perf_counter() - r0) * 1000.0)
        decisions[report["decision"]] = decisions.get(report["decision"], 0) + 1
    rss_after = _rss_mb()
    stats = latency_stats(latencies)
    model_path = ROOT / info["model_path"] if info.get("model_path") else None
    return {
        "backend": backend,
        "engine_info": info,
        "rows": len(texts),
        "load_seconds": load_seconds,
        "latency_ms": stats,
        "throughput_docs_per_second": round(1000.0 / stats["mean"], 2) if stats["mean"] else 0.0,
        "decisions_on_test": decisions,
        "rss_mb": {"before": rss_before, "after_load": rss_loaded, "after_warmup": rss_warm, "after": rss_after},
        "model_size_bytes": _dir_size(model_path) if model_path else 0,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark the full MedGuard engine on test.jsonl")
    parser.add_argument("--rows", type=int, default=0, help="limit rows (0 = all)")
    parser.add_argument("--no-deberta", action="store_true")
    parser.add_argument("--out", default=str(ROOT / "results" / "metrics" / "benchmark_engine.json"))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    rows: list[dict[str, Any]] = []
    with (ROOT / "data" / "test.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line))
    if args.rows > 0:
        rows = rows[:args.rows]
    texts = [r["text"] for r in rows]
    backends = ["lite"]
    if not args.no_deberta and (ROOT / "models" / "medguard-v4" / "model.safetensors").exists():
        backends.append("deberta:models/medguard-v4")
    results = {"schema_version": "1.0",
               "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
               "dataset": "data/test.jsonl", "rows": len(rows), "backends": {}}
    for backend in backends:
        res = benchmark_backend(backend, texts)
        results["backends"][backend] = res
        lat = res["latency_ms"]
        print(f"[{backend}] load {res['load_seconds']}s | mean {lat['mean']} ms median {lat['median']} ms "
              f"p95 {lat['p95']} ms | {res['throughput_docs_per_second']} docs/s | "
              f"RSS {res['rss_mb']['after_warmup']} -> {res['rss_mb']['after']} MB | decisions {res['decisions_on_test']}")
    if not args.no_write:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
