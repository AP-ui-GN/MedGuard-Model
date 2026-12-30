"""Independent PHI benchmark for MedGuard PHI V1 vs PHI V2 (synthetic data only).

Builds a fresh 120-document synthetic benchmark with new wording, new patient names and
new entity types (IP_ADDRESS, URL, AGE_OVER_89), then evaluates both detectors:

  * V1: core.phi.PHIDetector (8 types)
  * V2: core.phi_v2.PHIDetectorV2 (11 types, lexicon + context names)

on two benchmarks:
  * v1_benchmark: the 96-document benchmark from evaluation/phi_benchmark.py (reused)
  * v2_benchmark: the new 120-document benchmark built here

Groups in the V2 benchmark:
  labeled_single       30 docs, explicit labels for one entity type (plus patient name)
  multi_entity         30 docs, labeled block with all 11 entity types
  unlabeled_narrative  30 docs, patient names only in narrative sentences (no label)
  digital_identifiers  30 docs, IP address, URL, age over 89 (plus name and email)

All values are invented: .example domains, 555 phone numbers, documentation IP ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Fixed seed; deterministic.

Run:  .venv/Scripts/python evaluation/v2_phi_benchmark.py
Writes results/v2/metrics/phi_eval_v2.json.
"""
from __future__ import annotations

import argparse
import json
import random
import string
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.phi import ENTITY_TYPES as ENTITY_TYPES_V1  # noqa: E402
from core.phi import PHIDetector  # noqa: E402
from core.phi_v2 import ENTITY_TYPES as ENTITY_TYPES_V2  # noqa: E402
from core.phi_v2 import PHIDetectorV2  # noqa: E402
from evaluation.metrics import phi_prf  # noqa: E402
from evaluation.phi_benchmark import build_docs as build_v1_docs  # noqa: E402

SEED = 20261229

# 30 patient names for V2 benchmark documents: 24 common names that appear in the V2
# lexicon, and 6 names outside it (indices 0, 5, 10, 15, 20, 25) that only appear in
# narrative docs with strong context cues / subject-verb structures.
PATIENT_NAMES = [
    "Lorcan Featherstone", "Nadia Kowalski", "Emeka Chukwu", "Sofia Marchetti", "Ravi Deshmukh",
    "Niamh O'Callaghan", "Mei Tanaka", "Tomas Herrera", "Aisha Bello", "Chloe Dubois",
    "Aurelio Zavala", "Mateo Alvarez", "Hana Kimura", "Zara Qureshi", "Owen Fitzgerald",
    "Saoirse Devlin", "Priyanka Nair", "Kwame Mensah", "Ingrid Solberg", "Hassan Farouk",
    "Kwesi Adjei", "Yuki Watanabe", "Lucia Ferrari", "Darius Coleman", "Noor Alami",
    "Mireille Toussaint", "Freya Bergstrom", "Rohan Mehta", "Tamsin Ashworth", "Ibrahim Sesay",
]
NON_LEXICON_INDICES = {0, 5, 10, 15, 20, 25}

_STREETS = [
    "Bexley", "Harborview", "Marlowe", "Kestrel", "Ashcombe", "Wrenfield", "Dunmore",
    "Lindenwood", "Bramble", "Foxglove", "Hazelmere", "Quarry", "Thornbury", "Halcyon",
    "Muirfield", "Cavendish", "Pembroke", "Stanhope", "Whitmore", "Ellery", "Juniper",
    "Sablewood", "Oakhurst", "Merrivale", "Glenbrook", "Ravensworth", "Silverleaf",
    "Highgate", "Woodmere", "Cloverdale",
]
_STREET_TYPES = ["Lane", "Court", "Drive", "Street", "Road", "Avenue", "Way", "Place", "Terrace"]
_CITIES = [
    ("Fairhaven", "MA", "02719"), ("Brookmere", "NH", "03055"), ("Cedarville", "MI", "49719"),
    ("Millbrook", "NY", "12545"), ("Ashford", "CT", "06278"), ("Kingsley", "PA", "18826"),
    ("Dover Plains", "NY", "12522"), ("Westbrook", "ME", "04092"), ("Oakdale", "MN", "55128"),
    ("Pinehurst", "NC", "28374"), ("Redmond", "OR", "97756"), ("Georgetown", "TX", "78626"),
    ("Milton", "VT", "05468"), ("Clayton", "MO", "63105"), ("Bristol", "RI", "02809"),
    ("Hanover", "NH", "03755"), ("Madison", "WI", "53703"), ("Auburn", "AL", "36830"),
    ("Littleton", "CO", "80123"), ("Salem", "OR", "97301"), ("Concord", "MA", "01742"),
    ("Newport", "RI", "02840"), ("Sheffield", "AL", "35660"), ("Plymouth", "MA", "02360"),
    ("Norwich", "VT", "05055"), ("Amherst", "MA", "01002"), ("Bethlehem", "PA", "18018"),
    ("Clinton", "NY", "13323"), ("Exeter", "NH", "03833"), ("Windham", "CT", "06280"),
]
_URL_DOMAINS = [
    "portal.brightcare.example", "portal.medportal.example", "portal.careconnect.example",
    "portal.healthview.example", "portal.cliniclink.example",
]
_IP_PREFIXES = ["192.0.2.", "198.51.100.", "203.0.113."]
_DOC_TYPES = ["referral", "discharge", "lab_report", "portal_message", "radiology", "insurance_fax"]


def _token(rng: random.Random, length: int = 5) -> str:
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(length))


def build_patients(seed: int = SEED) -> list[dict[str, str]]:
    """Create 30 synthetic patients with values that do not contain each other."""
    rng = random.Random(seed)
    patients: list[dict[str, str]] = []
    used_values: set[str] = set()
    used_ips: set[str] = set()
    for i, name in enumerate(PATIENT_NAMES):
        for _attempt in range(500):
            mrn = f"{rng.randint(1000, 9899)}-{rng.randint(1000, 9899)}"
            dob = f"{rng.randint(1, 12):02d}/{rng.randint(1, 28):02d}/{rng.randint(1942, 2000)}"
            phone = f"(555) {rng.randint(201, 999):03d}-{rng.randint(1000, 9999)}"
            ins = f"{rng.choice(['HLT', 'MCD', 'PRV', 'MCR'])}-{rng.randint(1000000, 9999999)}"
            ssn = f"{rng.randint(101, 899)}-{rng.randint(10, 99)}-{rng.randint(1000, 9999)}"
            street = _STREETS[i % len(_STREETS)]
            stype = _STREET_TYPES[i % len(_STREET_TYPES)]
            city, state, zipc = _CITIES[i % len(_CITIES)]
            addr = f"{rng.randint(12, 9899)} {street} {stype}, {city}, {state} {zipc}"
            email = name.lower().replace("'", "").replace(" ", ".") + "@patient-mail.example"
            ip = rng.choice(_IP_PREFIXES) + str(rng.randint(11, 240))
            url = f"https://{rng.choice(_URL_DOMAINS)}/records/{_token(rng, 6)}"
            age = str(rng.choice([90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 101, 102]))
            values = {
                "name": name, "mrn": mrn, "dob": dob, "phone": phone, "ins": ins, "ssn": ssn,
                "addr": addr, "email": email, "ip": ip, "url": url, "age": age,
            }
            numbers = ["mrn", "dob", "phone", "ins", "ssn", "addr", "ip"]
            if any(age in values[k] for k in numbers):
                continue
            if any(values[a] in values[b] for a in values for b in values if a != b):
                continue
            if any(numbers_value in used_values for numbers_value in
                   (mrn, dob, phone, ins, ssn, addr, email, ip, url)):
                continue
            if ip in used_ips:
                continue
            used_ips.add(ip)
            used_values.update((mrn, dob, phone, ins, ssn, addr, email, ip, url))
            patients.append(values)
            break
        else:  # pragma: no cover - deterministic seed succeeds
            raise RuntimeError("could not build unique synthetic patient values")
    return patients


_TYPE_FIELD = {
    "MRN": "mrn", "DOB": "dob", "PHONE": "phone", "EMAIL": "email", "INSURANCE_ID": "ins",
    "SSN": "ssn", "ADDRESS": "addr", "NAME": "name", "IP_ADDRESS": "ip", "URL": "url",
    "AGE_OVER_89": "age",
}

# Fresh labeled templates (wording differs from the V1 benchmark).
_LABELED_TEMPLATES = {
    "MRN": "Chart review for {name}: medical record number {mrn}. Blood pressure 122/74. Continue current medications.",
    "DOB": "{name} checked in for a routine visit. Date of birth {dob}. No new complaints today.",
    "PHONE": "The front desk will call {name} at {phone} to confirm the appointment time.",
    "EMAIL": "A portal message was sent to {email} with instructions for {name}. No reply is needed.",
    "INSURANCE_ID": "Eligibility for {name} was verified with member ID {ins}. The plan covers the scheduled visit.",
    "SSN": "Registration paperwork for {name} lists SSN {ssn}. The billing office will file the form.",
    "ADDRESS": "Letters for {name} go to {addr}. The patient asked for paper statements.",
    "NAME": "Patient: {name}. Routine wellness visit. Blood pressure 118/72.",
    "IP_ADDRESS": "The portal session for {name} started from IP address {ip}. The chart was opened and closed.",
    "URL": "A secure form for {name} is available at {url}. The care team will review it tomorrow.",
    "AGE_OVER_89": "{name} attended the senior wellness clinic. Age: {age}. Blood pressure 124/70.",
}

_NARRATIVE_TEMPLATES = [
    "{name} was seen in the cardiology clinic today for a routine check. Blood pressure 128/76. Continue current medications.",
    "Follow-up call to {name} confirmed that the swelling has gone down. Return in three months.",
    "The chart for {name} notes good medication adherence and stable laboratory results.",
    "{name}'s appointment has been moved to Thursday morning at the east clinic.",
    "A referral was sent for {name} to discuss sleep study options.",
    "The nurse spoke with {name} about diet and scheduled a follow-up visit.",
    "{name} attended the diabetes education class and asked about meal planning.",
    "Discharge instructions for {name} were reviewed before leaving the unit.",
    "The care team contacted {name} after the final results were posted.",
    "Physical therapy notes for {name} show steady improvement in walking.",
]

_DIGITAL_TEMPLATES = [
    "Remote access note: {name} opened the patient portal from IP address {ip}. The uploaded form is stored at {url}. "
    "Age: {age}. A confirmation email was sent to {email}. No changes were made to the medication list.",
    "Portal audit for {name}: sign-in from {ip}; shared link {url}; Age: {age}; contact email {email}. "
    "The visit summary was downloaded once.",
    "Security log entry: {email} signed in for {name} from IP address {ip}. The document at {url} was viewed. "
    "Patient age: {age}. No other records were opened.",
]
# Note: "Patient age: {age}" also matches the AGE pattern (age ... 90-102).


def _add_gold(text: str, items: list[tuple[str, str]], doc_id: str) -> list[dict[str, Any]]:
    gold: list[dict[str, Any]] = []
    for etype, value in items:
        count = text.count(value)
        if count != 1:
            raise ValueError(f"{doc_id}: gold {etype} {value!r} occurs {count} times")
        start = text.index(value)
        gold.append({"type": etype, "text": value, "start": start, "end": start + len(value)})
    gold.sort(key=lambda g: g["start"])
    for a, b in zip(gold, gold[1:]):
        if a["end"] > b["start"]:
            raise ValueError(f"{doc_id}: overlapping gold {a} and {b}")
    return gold


def build_v2_docs(seed: int = SEED) -> list[dict[str, Any]]:
    """Build the 120-document independent PHI V2 benchmark."""
    patients = build_patients(seed)
    docs: list[dict[str, Any]] = []

    # 1) labeled_single: existing 8 types x 3 docs + new 3 types x 2 docs = 30 docs.
    n = 0
    for etype in ENTITY_TYPES_V2:
        reps = 2 if etype in ("IP_ADDRESS", "URL", "AGE_OVER_89") else 3
        template = _LABELED_TEMPLATES[etype]
        for _ in range(reps):
            p = patients[n % len(patients)]
            n += 1
            text = template.format(**p)
            items: list[tuple[str, str]] = [(etype, p[_TYPE_FIELD[etype]])]
            if etype != "NAME":
                items.append(("NAME", p["name"]))
            doc_id = f"PHI2-L-{len(docs) + 1:03d}"
            docs.append({"id": doc_id, "group": "labeled_single", "text": text,
                         "gold": _add_gold(text, items, doc_id)})

    # 2) multi_entity: 30 docs, labeled block with all 11 entity types.
    for i in range(30):
        p = patients[i]
        text = (
            f"Patient: {p['name']}\n"
            f"MRN: {p['mrn']}\n"
            f"DOB: {p['dob']}\n"
            f"Phone: {p['phone']}\n"
            f"Email: {p['email']}\n"
            f"Insurance ID: {p['ins']}\n"
            f"SSN: {p['ssn']}\n"
            f"Address: {p['addr']}\n"
            f"Last portal IP: {p['ip']}\n"
            f"Portal link: {p['url']}\n"
            f"Age: {p['age']}\n"
            "Routine follow-up. Blood pressure 126/78. Continue current medications.\n"
        )
        doc_id = f"PHI2-M-{i + 1:03d}"
        items = [(t, p[_TYPE_FIELD[t]]) for t in ENTITY_TYPES_V2]
        docs.append({"id": doc_id, "group": "multi_entity", "text": text,
                     "gold": _add_gold(text, items, doc_id)})

    # 3) unlabeled_narrative: 30 docs, names only, no labels.
    for i in range(30):
        p = patients[i]
        template = _NARRATIVE_TEMPLATES[i % len(_NARRATIVE_TEMPLATES)]
        text = template.format(name=p["name"])
        doc_id = f"PHI2-N-{i + 1:03d}"
        docs.append({"id": doc_id, "group": "unlabeled_narrative", "text": text,
                     "gold": _add_gold(text, [("NAME", p["name"])], doc_id)})

    # 4) digital_identifiers: 30 docs with IP, URL, age over 89, email and name.
    for i in range(30):
        p = patients[(i + 3) % 30]
        template = _DIGITAL_TEMPLATES[i % len(_DIGITAL_TEMPLATES)]
        text = template.format(**p)
        doc_id = f"PHI2-D-{i + 1:03d}"
        items = [("NAME", p["name"]), ("IP_ADDRESS", p["ip"]), ("URL", p["url"]),
                 ("AGE_OVER_89", p["age"]), ("EMAIL", p["email"])]
        docs.append({"id": doc_id, "group": "digital_identifiers", "text": text,
                     "gold": _add_gold(text, items, doc_id)})

    ids = [d["id"] for d in docs]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate document ids")
    return docs


def evaluate_detector(detector: Any, docs: list[dict[str, Any]], entity_types: list[str]) -> dict[str, Any]:
    """Entity-level precision/recall/F1 and redaction accuracy (same definitions as V1)."""
    total_tp = total_fp = total_fn = 0
    by_type: dict[str, dict[str, int]] = {t: {"tp": 0, "fp": 0, "fn": 0} for t in entity_types}
    by_group: dict[str, dict[str, int]] = {}
    per_group_red: dict[str, dict[str, int]] = {}
    redaction_ok = 0
    redaction_leaks = 0
    gold_total = 0
    for doc in docs:
        group = doc["group"]
        by_group.setdefault(group, {"tp": 0, "fp": 0, "fn": 0})
        per_group_red.setdefault(group, {"gold": 0, "redacted": 0, "leaked": 0})
        redaction = detector.redact(doc["text"])
        detected = redaction.entities
        matched: set[int] = set()
        for g in doc["gold"]:
            gtype = g["type"]
            hit = False
            for idx, d in enumerate(detected):
                if idx in matched:
                    continue
                if d.type == gtype and d.text == g["text"]:
                    matched.add(idx)
                    by_type.setdefault(gtype, {"tp": 0, "fp": 0, "fn": 0})["tp"] += 1
                    by_group[group]["tp"] += 1
                    total_tp += 1
                    hit = True
                    break
            if not hit:
                by_type.setdefault(gtype, {"tp": 0, "fp": 0, "fn": 0})["fn"] += 1
                by_group[group]["fn"] += 1
                total_fn += 1
            gold_total += 1
            per_group_red[group]["gold"] += 1
            if g["text"] not in redaction.redacted_text:
                redaction_ok += 1
                per_group_red[group]["redacted"] += 1
            else:
                redaction_leaks += 1
                per_group_red[group]["leaked"] += 1
        for idx, d in enumerate(detected):
            if idx not in matched:
                by_type.setdefault(d.type, {"tp": 0, "fp": 0, "fn": 0})["fp"] += 1
                by_group[group]["fp"] += 1
                total_fp += 1
    types_out = list(entity_types) + [t for t in by_type if t not in entity_types]
    return {
        "detector": getattr(detector, "name", type(detector).__name__),
        "types": list(detector.types),
        "documents": len(docs),
        "gold_entities": gold_total,
        "overall": {
            **phi_prf(total_tp, total_fp, total_fn),
            "redaction_accuracy": round(redaction_ok / gold_total, 4) if gold_total else 0.0,
            "redaction_leaks": redaction_leaks,
        },
        "by_type": {t: phi_prf(**by_type[t]) for t in types_out if t in by_type},
        "by_group": {
            g: {**phi_prf(**by_group[g]),
                "redaction_accuracy": round(per_group_red[g]["redacted"] / per_group_red[g]["gold"], 4)
                if per_group_red[g]["gold"] else 0.0,
                "leaked": per_group_red[g]["leaked"]}
            for g in by_group
        },
    }


def run() -> dict[str, Any]:
    v1_docs = build_v1_docs()
    v2_docs = build_v2_docs()
    detectors = {
        "v1": PHIDetector(types=ENTITY_TYPES_V1),
        "v2": PHIDetectorV2(),
    }
    out: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "benchmarks": {},
        "notes": [
            "All documents are synthetic; names, values, .example domains, 555 phone numbers "
            "and documentation IP ranges (192.0.2.x, 198.51.100.x, 203.0.113.x) are invented.",
            "v1_benchmark is the 96-document benchmark from evaluation/phi_benchmark.py (reused).",
            "v2_benchmark is an independent 120-document benchmark with new wording, new names "
            "and 3 new entity types (IP_ADDRESS, URL, AGE_OVER_89); it shares no templates with "
            "the V1 benchmark. It was written by the same team and is not a clinical dataset.",
            "Entity match = same type and exact value, one-to-one. A detector that returns a "
            "different type for a gold span gets one FP and one FN.",
            "PHI V1 does not know IP_ADDRESS, URL or AGE_OVER_89; lower V1 recall on the V2 "
            "benchmark is expected and shows the coverage gap.",
            "6 of the 30 narrative names in the V2 benchmark are outside the V2 name lexicon; "
            "they appear only in cue / subject-verb / possessive structures.",
        ],
    }
    for bench_name, docs in (("v1_benchmark", v1_docs), ("v2_benchmark", v2_docs)):
        groups = sorted({d["group"] for d in docs})
        gold_types = sorted({g["type"] for d in docs for g in d["gold"]})
        bench: dict[str, Any] = {
            "documents": len(docs),
            "gold_entities": sum(len(d["gold"]) for d in docs),
            "groups": groups,
            "gold_types": gold_types,
            "entity_types": list(ENTITY_TYPES_V2),
        }
        for det_name, det in detectors.items():
            bench[det_name] = evaluate_detector(det, docs, list(ENTITY_TYPES_V2))
        out["benchmarks"][bench_name] = bench
    return out


def _print_summary(result: dict[str, Any]) -> None:
    for bench_name, bench in result["benchmarks"].items():
        print(f"== {bench_name}: {bench['documents']} docs, {bench['gold_entities']} gold entities ==")
        for det in ("v1", "v2"):
            r = bench[det]
            o = r["overall"]
            print(f"  {det}: P {o['precision']} R {o['recall']} F1 {o['f1']} | redaction "
                  f"{o['redaction_accuracy']} leaks {o['redaction_leaks']} | tp {o['tp']} fp {o['fp']} fn {o['fn']}")
            for g, m in r["by_group"].items():
                print(f"     {g}: P {m['precision']} R {m['recall']} F1 {m['f1']} redaction {m['redaction_accuracy']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the independent V1-vs-V2 PHI benchmark")
    parser.add_argument("--out", default=str(ROOT / "results" / "v2" / "metrics" / "phi_eval_v2.json"))
    parser.add_argument("--no-write", action="store_true")
    args = parser.parse_args(argv)
    result = run()
    _print_summary(result)
    if not args.no_write:
        out = Path(args.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
