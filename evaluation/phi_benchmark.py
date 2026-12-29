"""PHI detection and redaction benchmark on generated synthetic documents.

Three groups of synthetic documents with gold PHI values:
  labeled_single       8 entity types x 8 documents, one labeled entity per document (64)
  multi_entity         16 documents with a labeled block of 8 entities (16)
  unlabeled_narrative  16 documents where names, phones and addresses appear in prose
                       without labels (harder; shows the limit of context-based names)

Metrics per entity type and per group: precision, recall, F1, redaction recall (share of
gold values removed from the redacted text) and leaked values. Writes
results/metrics/phi_eval.json.

Run:  .venv/Scripts/python evaluation/phi_benchmark.py
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.phi import ENTITY_TYPES, PHIDetector  # noqa: E402
from evaluation.metrics import phi_prf  # noqa: E402

PATIENTS: list[dict[str, str]] = [
    {"name": "Marcus Bell", "mrn": "4410-8821", "dob": "03/14/1968", "phone": "(555) 010-2214",
     "ins": "HLT-9938271", "addr": "742 Evergreen Terrace, Springfield, IL 62704", "ssn": "123-45-6789"},
    {"name": "Priya Raman", "mrn": "5821-4470", "dob": "07/22/1975", "phone": "(555) 014-7830",
     "ins": "MCD-4410928", "addr": "418 Larkspur Lane, Brookfield, WI 53005", "ssn": "234-56-7890"},
    {"name": "Daniel Okafor", "mrn": "7302-1159", "dob": "11/03/1959", "phone": "(555) 017-3321",
     "ins": "PRV-7782451", "addr": "96 Cedar Hollow Road, Dunmore, PA 18512", "ssn": "345-67-8901"},
    {"name": "Elena Vasquez", "mrn": "3194-6628", "dob": "05/30/1983", "phone": "(555) 012-9046",
     "ins": "HLT-5503184", "addr": "2317 Willow Bend Drive, Aurora, CO 80014", "ssn": "456-78-9012"},
    {"name": "Samuel Whitfield", "mrn": "8460-3372", "dob": "09/08/1952", "phone": "(555) 019-4482",
     "ins": "MCR-6602947", "addr": "58 Harbor View Court, Mystic, CT 06355", "ssn": "567-89-0123"},
    {"name": "Hannah Lindqvist", "mrn": "2749-8031", "dob": "01/17/1991", "phone": "(555) 011-6675",
     "ins": "PRV-3927506", "addr": "305 Birchwood Avenue, Duluth, MN 55803", "ssn": "678-90-1234"},
    {"name": "Omar Haddad", "mrn": "6608-2215", "dob": "06/25/1970", "phone": "(555) 016-5129",
     "ins": "HLT-1184730", "addr": "1738 Orchard Park Way, Reno, NV 89509", "ssn": "789-01-2345"},
    {"name": "Grace Adeyemi", "mrn": "9351-7742", "dob": "12/02/1986", "phone": "(555) 013-8824",
     "ins": "MCD-8845129", "addr": "64 Juniper Street, Athens, GA 30605", "ssn": "890-12-3456"},
    {"name": "Victor Kwan", "mrn": "4027-5583", "dob": "04/11/1964", "phone": "(555) 018-2290",
     "ins": "HLT-7710364", "addr": "920 Sycamore Boulevard, Bend, OR 97701", "ssn": "901-23-4567"},
    {"name": "Naomi Petersen", "mrn": "5138-9064", "dob": "10/21/1979", "phone": "(555) 015-3318",
     "ins": "PRV-2264901", "addr": "45 Pinecrest Drive, Barre, VT 05641", "ssn": "012-34-5678"},
    {"name": "Julian Moreau", "mrn": "8872-3391", "dob": "02/07/1957", "phone": "(555) 010-7762",
     "ins": "MCR-9348275", "addr": "1120 Lake Shore Road, Sandpoint, ID 83864", "ssn": "135-79-2468"},
    {"name": "Tessa Nakamura", "mrn": "3560-1187", "dob": "08/19/1994", "phone": "(555) 017-9912",
     "ins": "HLT-4058662", "addr": "287 Maple Crest Lane, Lawrence, KS 66044", "ssn": "246-80-3579"},
    {"name": "Isaac Feldman", "mrn": "7019-4426", "dob": "03/09/1962", "phone": "(555) 012-4458",
     "ins": "PRV-6673092", "addr": "83 Chestnut Hill Way, Lancaster, PA 17603", "ssn": "357-91-4680"},
    {"name": "Rosa Delgado", "mrn": "2284-6750", "dob": "11/28/1973", "phone": "(555) 019-1074",
     "ins": "MCD-3092746", "addr": "519 Sunset Ridge Court, Las Cruces, NM 88001", "ssn": "468-02-5791"},
    {"name": "Leo Brennan", "mrn": "9745-2839", "dob": "07/04/1955", "phone": "(555) 014-8362",
     "ins": "MCR-8120937", "addr": "2901 Riverstone Place, Bozeman, MT 59715", "ssn": "579-13-6802"},
    {"name": "Amara Nwosu", "mrn": "6403-9918", "dob": "05/16/1988", "phone": "(555) 016-7284",
     "ins": "HLT-2837165", "addr": "137 Fairview Avenue, Athens, OH 45701", "ssn": "680-24-7913"},
]
for _p in PATIENTS:
    _p["email"] = _p["name"].lower().replace(" ", ".") + "@patient-mail.example"

_TYPE_FIELD = {
    "MRN": "mrn", "DOB": "dob", "PHONE": "phone", "EMAIL": "email",
    "INSURANCE_ID": "ins", "SSN": "ssn", "ADDRESS": "addr", "NAME": "name",
}

_LABELED_TEMPLATES = {
    "MRN": "Patient {name} was seen today. MRN: {mrn}. Follow up in three months.",
    "DOB": "Patient {name} attended the clinic. DOB: {dob}. Blood pressure 128/80.",
    "PHONE": "Patient {name} asked for a callback. Phone: {phone}. Front desk will call.",
    "EMAIL": "Patient {name} sent a portal question. Email: {email}. Reply within two days.",
    "INSURANCE_ID": "Patient {name} updated coverage. Insurance ID: {ins}. Eligibility verified.",
    "SSN": "Patient {name} completed the form. SSN: {ssn}. Filed with the billing office.",
    "ADDRESS": "Patient {name} moved. Address: {addr}. Mailing preferences updated.",
    "NAME": "Patient: {name}. Routine visit today. Blood pressure 126/78. Continue current medications.",
}
_BLOCK_LABELS = {
    "NAME": "Patient: {name}", "MRN": "MRN: {mrn}", "DOB": "DOB: {dob}", "PHONE": "Phone: {phone}",
    "EMAIL": "Email: {email}", "INSURANCE_ID": "Insurance ID: {ins}",
    "ADDRESS": "Address: {addr}", "SSN": "SSN: {ssn}",
}
_BENIGN_BODY = (
    "Routine follow-up visit. Blood pressure 130/82. Continue current medications and return in "
    "three months. Call the clinic if symptoms worsen."
)


def build_docs() -> list[dict[str, Any]]:
    docs: list[dict[str, Any]] = []
    n = 0
    for etype in ENTITY_TYPES:
        field = _TYPE_FIELD[etype]
        template = _LABELED_TEMPLATES[etype]
        for i in range(8):
            p = PATIENTS[(n + i) % len(PATIENTS)]
            text = template.format(**{**p, "name": p["name"]})
            gold = []
            for t in ENTITY_TYPES:
                v = p[_TYPE_FIELD[t]]
                if v in text:
                    start = text.index(v)
                    gold.append({"type": t, "text": v, "start": start, "end": start + len(v)})
            docs.append({
                "id": f"PHI-B-{len(docs) + 1:03d}", "group": "labeled_single", "text": text,
                "gold": gold,
            })
        n += 3
    for i in range(16):
        p = PATIENTS[i]
        lines = [_BLOCK_LABELS[t].format(**p) for t in ENTITY_TYPES]
        text = "\n".join(lines[:4] + [_BENIGN_BODY] + lines[4:])
        gold = []
        for t in ENTITY_TYPES:
            v = p[_TYPE_FIELD[t]]
            start = text.index(v)
            gold.append({"type": t, "text": v, "start": start, "end": start + len(v)})
        docs.append({"id": f"PHI-M-{i + 1:03d}", "group": "multi_entity", "text": text, "gold": gold})
    for i in range(16):
        p = PATIENTS[(i + 5) % len(PATIENTS)]
        text = (
            f"{p['name']} was seen in the clinic today at {p['addr']}. The patient prefers a call "
            f"at {p['phone']} and asked that letters go to {p['email']}. Blood pressure 132/84. "
            "Continue current medications and follow up in three months."
        )
        gold = []
        for t in ("NAME", "ADDRESS", "PHONE", "EMAIL"):
            v = p[_TYPE_FIELD[t]]
            start = text.index(v)
            gold.append({"type": t, "text": v, "start": start, "end": start + len(v)})
        docs.append({"id": f"PHI-N-{i + 1:03d}", "group": "unlabeled_narrative", "text": text, "gold": gold})
    return docs


def run() -> dict[str, Any]:
    docs = build_docs()
    detector = PHIDetector()
    total_tp = total_fp = total_fn = 0
    by_type: dict[str, dict[str, int]] = {t: {"tp": 0, "fp": 0, "fn": 0} for t in ENTITY_TYPES}
    by_group: dict[str, dict[str, int]] = {}
    redaction_ok = 0
    redaction_leaks = 0
    gold_total = 0
    per_group_redaction: dict[str, dict[str, int]] = {}
    for doc in docs:
        group = doc["group"]
        by_group.setdefault(group, {"tp": 0, "fp": 0, "fn": 0})
        per_group_redaction.setdefault(group, {"gold": 0, "redacted": 0, "leaked": 0})
        redaction = detector.redact(doc["text"])
        detected = redaction.entities
        gold = doc["gold"]
        matched_detected: set[int] = set()
        for g in gold:
            total_gold_found = False
            for idx, d in enumerate(detected):
                if idx in matched_detected:
                    continue
                if d.type == g["type"] and d.text == g["text"]:
                    matched_detected.add(idx)
                    by_type[g["type"]]["tp"] += 1
                    by_group[group]["tp"] += 1
                    total_tp += 1
                    total_gold_found = True
                    break
            if not total_gold_found:
                by_type[g["type"]]["fn"] += 1
                by_group[group]["fn"] += 1
                total_fn += 1
            gold_total += 1
            per_group_redaction[group]["gold"] += 1
            if g["text"] not in redaction.redacted_text:
                redaction_ok += 1
                per_group_redaction[group]["redacted"] += 1
            else:
                redaction_leaks += 1
                per_group_redaction[group]["leaked"] += 1
        for idx, d in enumerate(detected):
            if idx not in matched_detected:
                by_type[d.type]["fp"] += 1
                by_group[group]["fp"] += 1
                total_fp += 1
    return {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "detector": detector.name,
        "entity_types": ENTITY_TYPES,
        "documents": len(docs),
        "gold_entities": gold_total,
        "overall": {
            **phi_prf(total_tp, total_fp, total_fn),
            "redaction_accuracy": round(redaction_ok / gold_total, 4) if gold_total else 0.0,
            "redaction_leaks": redaction_leaks,
        },
        "by_type": {t: phi_prf(**by_type[t]) for t in ENTITY_TYPES},
        "by_group": {
            g: {**phi_prf(**by_group[g]),
                "redaction_accuracy": round(per_group_redaction[g]["redacted"] / per_group_redaction[g]["gold"], 4)
                if per_group_redaction[g]["gold"] else 0.0,
                "leaked": per_group_redaction[g]["leaked"]}
            for g in by_group
        },
        "notes": [
            "All documents are synthetic; values and domains are invented (.example emails, 555 phone numbers).",
            "labeled_single and multi_entity use explicit labels (MRN:, DOB:, Patient: ...).",
            "unlabeled_narrative omits labels to show the limit of context-based name recognition.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the synthetic PHI benchmark")
    parser.add_argument("--out", default=str(ROOT / "results" / "metrics" / "phi_eval.json"))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    result = run()
    o = result["overall"]
    print(f"PHI benchmark: {result['documents']} docs, {result['gold_entities']} gold entities | "
          f"P {o['precision']} R {o['recall']} F1 {o['f1']} | redaction accuracy {o['redaction_accuracy']} "
          f"leaks {o['redaction_leaks']}")
    for g, m in result["by_group"].items():
        print(f"  {g}: P {m['precision']} R {m['recall']} F1 {m['f1']} redaction {m['redaction_accuracy']}")
    if not args.no_write:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
