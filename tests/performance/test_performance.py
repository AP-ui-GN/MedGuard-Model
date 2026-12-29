"""Performance and resource tests (single laptop CPU, generous limits)."""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

import psutil

from evaluation.metrics import latency_stats

ROOT = Path(__file__).resolve().parents[2]


def _test_texts(n: int = 20) -> list[str]:
    rows = []
    with (ROOT / "data" / "test.jsonl").open(encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                rows.append(json.loads(line)["text"])
            if len(rows) >= n:
                break
    return rows


def test_lite_engine_latency_and_throughput(engine):
    texts = _test_texts(20)
    engine.analyze_text("Warm-up note. Blood pressure 120/80. Follow up in one month.")
    latencies = []
    for text in texts:
        t0 = time.perf_counter()
        report = engine.analyze_text(text, source="performance")
        latencies.append((time.perf_counter() - t0) * 1000.0)
        assert report["error"] is None
    stats = latency_stats(latencies)
    assert stats["median"] < 250.0, stats
    assert stats["p95"] < 800.0, stats
    assert 1000.0 / stats["mean"] >= 5.0, stats


def test_rules_only_latency(rules):
    texts = _test_texts(20)
    rules.analyze("warm up")
    latencies = []
    for text in texts:
        t0 = time.perf_counter()
        rules.analyze(text)
        latencies.append((time.perf_counter() - t0) * 1000.0)
    assert statistics.median(latencies) < 50.0


def test_large_document_handling_is_fast(engine):
    filler = (
        "The patient reports feeling well overall and denies chest pain or shortness of breath at rest. "
        "Vital signs remain stable and within the expected range. "
    )
    text = "Comprehensive clinic summary, 2027-03-09: " + filler * 140  # about 28k characters
    t0 = time.perf_counter()
    report = engine.analyze_text(text)
    elapsed = time.perf_counter() - t0
    assert report["error"] is None
    assert report["chunks"] >= 5
    assert elapsed < 5.0, elapsed


def test_memory_usage_is_bounded(engine):
    engine.analyze_text("Warm-up note. Blood pressure 120/80.")
    rss_mb = psutil.Process().memory_info().rss / (1024 * 1024)
    assert rss_mb < 4000.0, rss_mb


def test_lite_model_file_size():
    path = ROOT / "models" / "medguard-lite-v1.joblib"
    assert path.exists()
    assert path.stat().st_size < 10 * 1024 * 1024
