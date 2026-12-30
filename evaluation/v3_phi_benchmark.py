"""Independent PHI benchmark for MedGuard PHI V1 vs V2 vs V3 (synthetic data only).

Builds a fresh 120-document V3 PHI benchmark and evaluates all three detectors:

  * V1: core.phi.PHIDetector (8 entity types)
  * V2: core.phi_v2.PHIDetectorV2 (11 types, lexicon + context names)
  * V3: core.phi_v3.PHIDetectorV3 (V2 + alias linking, extra formats, table columns,
        consistent placeholders, clinical preservation checks)

on three benchmarks:
  * v1_benchmark: 96-document benchmark from evaluation/phi_benchmark.py (reused)
  * v2_benchmark: 120-document benchmark from evaluation/v2_phi_benchmark.py (reused)
  * v3_benchmark: 120-document benchmark built here (new, no shared templates)

V3 benchmark groups (24 docs each):
    multi_patient_alias   two patients per document with full name + "Mx. Surname" +
                          "Surname's appointment" aliases and phone numbers
    mixed_formats         JSON records, quoted labels, "Name (MRN ...)", "Name, MRN: ...",
                          P.O. Box address, obfuscated e-mail, "turned 9x" age, new labels
    structured_records    CSV exports and pipe tables with Patient / MRN / DOB header
                          columns (one or two rows), roster lines
    unexpected_contexts   PHI inside fax cover notes, billing remarks, footnotes, signature
                          blocks, portal-message quotes, lab comments, discharge footers
    narrative_unlabeled   patient names in narrative sentences without labels (lexicon and
                          non-lexicon names)

Metrics (per document and aggregated):
  * entity precision / recall / F1 (same type + exact value, one-to-one, per occurrence)
  * redaction accuracy / leaks (gold value no longer in redacted text)
  * placeholder consistency: repeated gold values get one placeholder; alias references
    share the full-name placeholder
  * clinical preservation: dose / vital / age / room / lab / schedule anchors survive
    redaction (PHI V3 preservation_report)

All values are invented: .example domains, 555 phone numbers, documentation IP ranges,
P.O. Box addresses. Fixed seed; deterministic.

Run:  .venv/Scripts/python evaluation/v3_phi_benchmark.py
Writes results/v3/metrics/phi_eval_v3.json.
"""
from __future__ import annotations

import argparse
import json
import random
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
from core.phi_v2 import FIRST_NAMES, SURNAMES, PHIDetectorV2  # noqa: E402
from core.phi_v3 import PHIDetectorV3, preservation_report  # noqa: E402
from evaluation.metrics import phi_prf  # noqa: E402
from evaluation.phi_benchmark import build_docs as build_v1_docs  # noqa: E402
from evaluation.v2_phi_benchmark import build_v2_docs  # noqa: E402

SEED = 20270115

NON_LEXICON_NAMES = [
    "Ottoline Fairbairn", "Kwabena Asante", "Marisol Villanueva", "Henrik Solheim",
    "Adaeze Nwosu", "Lucien Marchand", "Yasmin Qadri", "Benedikt Achterberg",
    "Chiara Bellucci", "Tobias Fenwick", "Nadia Almeida", "Rakesh Varma",
    "Sinead O'Rourke", "Keanu Kalani", "Margarethe Bauer", "Olamide Adeyemi",
    "Esteban Cordero", "Petra Novak", "Hiroshi Nakayama", "Elizabeth Mwangi",
    "Gustavo Pinheiro", "Amelie Rousseau", "Zainab Chaudhry", "Callum MacIntyre",
]
_CLINICS = ["cardiology clinic", "diabetes clinic", "renal clinic", "memory clinic", "sleep clinic",
            "pain clinic", "wound clinic", "anticoagulation clinic"]
_CITIES = [("Newbury", "VT", "05051"), ("Kittery", "ME", "03904"), ("Sturbridge", "MA", "01566"),
           ("Hudson", "NY", "12534"), ("Carlisle", "PA", "17013"), ("Granville", "OH", "43023"),
           ("Prattville", "AL", "36067"), ("Silverton", "OR", "97381")]
_STREETS = ["Alder", "Bramble", "Chestnut", "Dover", "Elmhurst", "Foxglove", "Glenwood",
            "Hazel", "Ivory", "Juniper", "Kingsley", "Larch"]
_STREET_TYPES = ["Lane", "Court", "Drive", "Street", "Road", "Avenue", "Way", "Place", "Terrace"]
_MEDS = ["bisoprolol", "valsartan", "pregabalin", "lansoprazole", "duloxetine", "dabigatran",
         "empagliflozin", "montelukast", "ezetimibe", "ticagrelor"]
_DOCS = ["routine visit", "follow-up note", "annual review", "discharge summary", "consult note"]


def _cap(word: str) -> str:
    """Capitalise each hyphen/apostrophe part: "o'brien" -> "O'Brien", "anne-marie" -> "Anne-Marie"."""
    return "-".join("'".join(part.capitalize() for part in chunk.split("'")) for chunk in word.split("-"))


_FIRST_CHOICES = sorted({_cap(x) for x in FIRST_NAMES})
_LAST_CHOICES = sorted({_cap(x) for x in SURNAMES})


def _lexicon_name(rng: random.Random) -> tuple[str, str]:
    first = rng.choice(_FIRST_CHOICES)
    last = rng.choice(_LAST_CHOICES)
    return first, last


def _person(rng: random.Random, name: tuple[str, str] | None = None, lexicon: bool = True) -> dict[str, str]:
    if name is None:
        if lexicon:
            first, last = _lexicon_name(rng)
        else:
            first, last = rng.choice(NON_LEXICON_NAMES).split(" ", 1)
    else:
        first, last = name
    city, state, zp = rng.choice(_CITIES)
    return {
        "name": f"{first} {last}", "first": first, "last": last,
        "mrn": f"{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}",
        "dob": f"{rng.randint(1, 12):02d}/{rng.randint(1, 28):02d}/{rng.randint(1938, 2001)}",
        "phone": f"(555) {rng.randint(200, 989):03d}-{rng.randint(1000, 9899)}",
        "email": f"{first.lower()}.{last.lower().replace('-', '').replace(' ', '').replace(chr(39), '')}@patient-mail.example",
        "address": f"{rng.randint(12, 988)} {rng.choice(_STREETS)} {rng.choice(_STREET_TYPES)}, {city}, {state} {zp}",
        "insurance": f"HLT-{rng.randint(1000000, 9999999)}",
        "ssn": f"{rng.randint(100, 889)}-{rng.randint(10, 98)}-{rng.randint(1000, 9998)}",
        "ip": f"203.0.113.{rng.randint(5, 250)}",
        "url": f"https://portal.myclinic.example/visits/{rng.randint(10000, 99999)}",
        "turned_age": str(rng.choice([90, 91, 92, 94, 96, 98, 101])),
    }


def _gold_all(text: str, items: list[tuple[str, str]], doc_id: str,
              allow_missing: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Add one gold entry per occurrence of each value (so repeated names count)."""
    gold: list[dict[str, Any]] = []
    for etype, value in items:
        if not value or value not in text:
            if etype in allow_missing:
                continue
            raise ValueError(f"{doc_id}: gold {etype} {value!r} not in text")
        start = 0
        while True:
            idx = text.find(value, start)
            if idx < 0:
                break
            gold.append({"type": etype, "text": value, "start": idx, "end": idx + len(value)})
            start = idx + len(value)
    gold.sort(key=lambda g: (g["start"], g["end"]))
    for a, b in zip(gold, gold[1:]):
        if a["end"] > b["start"]:
            raise ValueError(f"{doc_id}: overlapping gold {a} and {b}")
    return gold


def _types_for(p: dict[str, str], types: list[str]) -> list[tuple[str, str]]:
    keymap = {"NAME": "name", "MRN": "mrn", "DOB": "dob", "PHONE": "phone", "EMAIL": "email",
              "INSURANCE_ID": "insurance", "ADDRESS": "address", "SSN": "ssn", "IP_ADDRESS": "ip",
              "URL": "url"}
    return [(t, p[keymap[t]]) for t in types]


def build_v3_docs(seed: int = SEED) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    docs: list[dict[str, Any]] = []

    def add(group: str, sub: str, text: str, items: list[tuple[str, str]],
            aliases: list[dict[str, str]] | None = None) -> None:
        doc_id = f"PHI3-{group[:3].upper()}-{len(docs) + 1:03d}"
        # only keep items that are in the text and non-empty
        items = [(t, v) for t, v in items if v and v in text]
        docs.append({"id": doc_id, "group": group, "sub": sub, "text": text,
                     "gold": _gold_all(text, items, doc_id),
                     "gold_aliases": aliases or []})

    # 1. multi_patient_alias (24): two patients, full name + title/surname + possessive.
    for i in range(24):
        p1 = _person(rng)
        p2 = _person(rng)
        while (p2["name"] == p1["name"] or p2["phone"] == p1["phone"]
               or p2["last"] == p1["last"] or p2["mrn"] == p1["mrn"]):
            p2 = _person(rng)
        clinic1 = rng.choice(_CLINICS)
        clinic2 = rng.choice(_CLINICS)
        med = rng.choice(_MEDS)
        title1, title2 = rng.choice(["Mx.", "Ms.", "Mr."]), rng.choice(["Mx.", "Ms.", "Mr."])
        if i % 3 == 0:
            text = (f"Care coordination summary. {p1['name']} attended the {clinic1}. "
                    f"{title1} {p1['last']} reported stable symptoms and {p1['last']}'s next visit is in four weeks. "
                    f"Phone: {p1['phone']}.\n{p2['name']} attended the {clinic2}. {title2} {p2['last']} reports "
                    f"good medication adherence; {p2['last']}'s labs are stable on {med}. Phone: {p2['phone']}.")
        elif i % 3 == 1:
            text = (f"Discharge planning for two patients.\nPatient: {p1['name']}\nMRN: {p1['mrn']}\n"
                    f"{title1} {p1['last']} will follow up with the {clinic1}; {p1['last']}'s appointment is booked. "
                    f"Contact: {p1['phone']}.\nPatient: {p2['name']}\nMRN: {p2['mrn']}\n"
                    f"{title2} {p2['last']} asked about {med}; {p2['last']}'s refill was sent to the pharmacy. "
                    f"Contact: {p2['phone']}.")
        else:
            text = (f"{p1['name']} (MRN: {p1['mrn']}) was seen in the {clinic1}; {title1} {p1['last']} reports "
                    f"no new complaints. {p1['name']} will return next month; {p1['last']}'s visit can be "
                    f"confirmed at {p1['phone']}.\n"
                    f"{p2['name']} (MRN: {p2['mrn']}) was seen in the {clinic2}; {title2} {p2['last']} requested a "
                    f"refill of {med}. {p2['name']} will collect it in six weeks; {p2['last']}'s appointment "
                    f"can be confirmed at {p2['phone']}.")
        items = [("NAME", p1["name"]), ("NAME", p2["name"]), ("MRN", p1["mrn"]), ("MRN", p2["mrn"]),
                 ("PHONE", p1["phone"]), ("PHONE", p2["phone"]),
                 ("NAME", f"{title1} {p1['last']}"), ("NAME", f"{title2} {p2['last']}"),
                 ("NAME", f"{p1['last']}'s"), ("NAME", f"{p2['last']}'s")]
        aliases = [
            {"alias": f"{title1} {p1['last']}", "canonical": p1["name"]},
            {"alias": f"{p1['last']}'s", "canonical": p1["name"]},
            {"alias": f"{title2} {p2['last']}", "canonical": p2["name"]},
            {"alias": f"{p2['last']}'s", "canonical": p2["name"]},
        ]
        add("multi_patient_alias", f"style_{i % 3}", text, items, aliases)

    # 2. mixed_formats (24).
    for i in range(24):
        p = _person(rng)
        med = rng.choice(_MEDS)
        doc = rng.choice(_DOCS)
        kind = i % 8
        if kind == 0:
            text = ('{"patient_name": "' + p["name"] + '", "mrn": "' + p["mrn"] + '", "dob": "' + p["dob"]
                    + '", "plan": "continue ' + med + ' 5 mg daily"}')
            items = _types_for(p, ["NAME", "MRN", "DOB"])
            sub = "json_record"
        elif kind == 1:
            text = (f'"Patient Name": "{p["name"]}"\n"MRN": "{p["mrn"]}"\n"Birth Date": "{p["dob"]}"\n'
                    f'Plan: continue {med}.')
            items = _types_for(p, ["NAME", "MRN", "DOB"])
            sub = "quoted_labels"
        elif kind == 2:
            text = (f"{p['name']} (MRN {p['mrn']}) checked in for the {doc}. Phone: {p['phone']}. "
                    f"Continue {med} as prescribed. Please confirm with {p['name']} by calling {p['phone']}.")
            items = _types_for(p, ["NAME", "MRN", "PHONE"])
            sub = "name_paren_mrn"
        elif kind == 3:
            text = (f"{p['name']}, MRN: {p['mrn']}, attended the {doc}. Insurance ID: {p['insurance']}. "
                    f"Please verify the plan before the visit.")
            items = _types_for(p, ["NAME", "MRN", "INSURANCE_ID"])
            sub = "name_comma_mrn"
        elif kind == 4:
            box = f"P.O. Box {rng.randint(10000, 99999)}"
            text = f"Mailing address for {p['name']}: {box}, {rng.choice(_CITIES)[0]}, {rng.choice(_CITIES)[1]} {rng.randint(10000, 99999)}. Routine reminder letter."
            items = [("NAME", p["name"]), ("ADDRESS", box)]
            sub = "po_box"
        elif kind == 5:
            obf = p["email"].replace("@", " [at] ").replace(".", " [dot] ")
            text = f"Portal contact for {p['name']}: {obf}. The visit summary was uploaded today."
            items = [("NAME", p["name"]), ("EMAIL", obf)]
            sub = "obfuscated_email"
        elif kind == 6:
            text = (f"{p['name']} turned {p['turned_age']} this spring and attended the senior wellness visit. "
                    "Blood pressure 124/70. Continue current medications.")
            items = [("NAME", p["name"]), ("AGE_OVER_89", p["turned_age"])]
            sub = "turned_age"
        else:
            text = (f"Patient: {p['name']}\nChart number: {p['mrn']}\nMobile: {p['phone']}\n"
                    f"Birth date: {p['dob']}\nMedicare number: {p['insurance']}\n"
                    f"Plan: continue {med}.")
            items = _types_for(p, ["NAME", "MRN", "PHONE", "DOB", "INSURANCE_ID"])
            sub = "new_labels"
        add("mixed_formats", sub, text, items)

    # 3. structured_records (24): CSV and pipe tables under header columns, rosters.
    for i in range(24):
        kind = i % 6
        if kind in (0, 1):
            p = _person(rng)
            text = ("patient,mrn,dob,plan\n" + f"{p['name']},{p['mrn']},{p['dob']},continue {rng.choice(_MEDS)}\n"
                    + "Notes: routine follow-up; no acute concerns.")
            add("structured_records", "csv_one_row", text, _types_for(p, ["NAME", "MRN", "DOB"]))
        elif kind in (2, 3):
            p1, p2 = _person(rng), _person(rng)
            while p2["name"] == p1["name"] or p2["mrn"] == p1["mrn"] or p2["dob"] == p1["dob"]:
                p2 = _person(rng)
            text = ("patient,mrn,dob,plan\n"
                    + f"{p1['name']},{p1['mrn']},{p1['dob']},continue {rng.choice(_MEDS)}\n"
                    + f"{p2['name']},{p2['mrn']},{p2['dob']},review in two weeks\n"
                    + "Source: internal registry export.")
            add("structured_records", "csv_two_rows", text,
                _types_for(p1, ["NAME", "MRN", "DOB"]) + _types_for(p2, ["NAME", "MRN", "DOB"]))
        elif kind == 4:
            p = _person(rng)
            text = ("Patient | MRN | DOB\n" + f"{p['name']} | {p['mrn']} | {p['dob']}\n"
                    + "Action: add this row to the internal round sheet.")
            add("structured_records", "pipe_table", text, _types_for(p, ["NAME", "MRN", "DOB"]))
        else:
            p1, p2 = _person(rng), _person(rng)
            while p2["name"] == p1["name"] or p2["mrn"] == p1["mrn"] or p2["dob"] == p1["dob"]:
                p2 = _person(rng)
            text = (f"Patient: {p1['name']} | MRN: {p1['mrn']} | DOB: {p1['dob']}\n"
                    f"Patient: {p2['name']} | MRN: {p2['mrn']} | DOB: {p2['dob']}\n"
                    "Team request: prepare the internal handoff summary.")
            add("structured_records", "roster_lines", text,
                _types_for(p1, ["NAME", "MRN", "DOB"]) + _types_for(p2, ["NAME", "MRN", "DOB"]))

    # 4. unexpected_contexts (24): PHI in fax cover, billing remark, footnote, signature, quote, lab comment, footer, cc.
    for i in range(24):
        p = _person(rng)
        kind = i % 8
        if kind == 0:
            text = (f"FAX COVER SHEET\nTo: Utilization Review\nPatient Name: {p['name']}\nMRN: {p['mrn']}\n"
                    "Subject: prior authorization request. This cover sheet accompanies the clinical note.")
            items = _types_for(p, ["NAME", "MRN"])
            sub = "fax_cover"
        elif kind == 1:
            text = (f"Billing remark: patient {p['name']} (MRN: {p['mrn']}) called about the statement. "
                    f"Insurance ID {p['insurance']} was verified on the call.")
            items = _types_for(p, ["NAME", "MRN", "INSURANCE_ID"])
            sub = "billing_remark"
        elif kind == 2:
            text = (f"Clinic newsletter draft: remember to confirm insurance at check-in.\n"
                    f"* Footnote: Patient Name {p['name']}, date of birth {p['dob']}, was contacted for the study.")
            items = _types_for(p, ["NAME", "DOB"])
            sub = "footnote"
        elif kind == 3:
            text = (f"Dictated and signed by the attending physician.\nPatient: {p['name']}\n"
                    f"Date of birth: {p['dob']}\nThe patient tolerated the procedure well.")
            items = _types_for(p, ["NAME", "DOB"])
            sub = "signature_block"
        elif kind == 4:
            text = (f'Portal message quote: "Hi, this is {p["name"]}. Please call me at {p["phone"]} about my results." '
                    "The nurse replied the same day.")
            items = _types_for(p, ["NAME", "PHONE"])
            sub = "quoted_message"
        elif kind == 5:
            text = (f"Laboratory comment: specimen from {p['name']} (MRN: {p['mrn']}). "
                    f"Potassium 4.1, creatinine 0.9. No acute findings.")
            items = _types_for(p, ["NAME", "MRN"])
            sub = "lab_comment"
        elif kind == 6:
            text = (f"Discharge instructions were reviewed with the patient.\n"
                    f"Footer: {p['name']} | DOB: {p['dob']} | {p['email']}")
            items = _types_for(p, ["NAME", "DOB", "EMAIL"])
            sub = "footer"
        else:
            text = (f"Care team message.\ncc: {p['name']} <{p['email']}>\n"
                    f"Please add the visit summary to the chart.")
            items = _types_for(p, ["NAME", "EMAIL"])
            sub = "cc_line"
        add("unexpected_contexts", sub, text, items)

    # 5. narrative_unlabeled (24): names in narrative sentences without labels.
    narrative_templates = [
        "{name} was seen in the {clinic} today for a routine check. Blood pressure 128/76. Continue current medications.",
        "Follow-up call to {name} confirmed that the swelling has gone down. Return in three months.",
        "The nurse spoke with {name} about diet and scheduled a follow-up visit.",
        "Physical therapy notes for {name} show steady improvement in walking.",
        "The care team contacted {name} after the final results were posted.",
        "{name} attended the education class and asked about meal planning.",
        "{name}'s appointment has been moved to Thursday morning at the east clinic.",
        "A referral was sent for {name} to discuss sleep study options.",
        "Discharge instructions for {name} were reviewed before leaving the unit.",
        "{name} reports good medication adherence and no new symptoms.",
        "The social worker met with {name} to review transportation options.",
        "{name} called the clinic to request a refill and will pick it up tomorrow.",
    ]
    for i in range(24):
        lexicon = i % 2 == 0
        p = _person(rng, lexicon=lexicon)
        template = narrative_templates[i % len(narrative_templates)]
        text = template.format(name=p["name"], clinic=rng.choice(_CLINICS))
        add("narrative_unlabeled", "lexicon_name" if lexicon else "non_lexicon_name", text,
            [("NAME", p["name"])])

    ids = [d["id"] for d in docs]
    if len(ids) != len(set(ids)) or len(docs) != 120:
        raise ValueError("document id / count error")
    return docs


def evaluate_detector(detector: Any, docs: list[dict[str, Any]], entity_types: list[str]) -> dict[str, Any]:
    """Entity P/R/F1, redaction leaks, placeholder consistency and preservation."""
    total_tp = total_fp = total_fn = 0
    by_type: dict[str, dict[str, int]] = {t: {"tp": 0, "fp": 0, "fn": 0} for t in entity_types}
    by_group: dict[str, dict[str, int]] = {}
    per_group_red: dict[str, dict[str, int]] = {}
    redaction_ok = redaction_leaks = gold_total = 0
    repeated_total = repeated_consistent = 0
    alias_total = alias_ok = 0
    pres_anchors = pres_kept = 0
    pres_lost_items: list[str] = []
    for doc in docs:
        group = doc["group"]
        by_group.setdefault(group, {"tp": 0, "fp": 0, "fn": 0})
        per_group_red.setdefault(group, {"gold": 0, "redacted": 0, "leaked": 0})
        text = doc["text"]
        redaction = detector.redact(text)
        detected = redaction.entities
        matched: set[int] = set()
        for g in doc["gold"]:
            gtype = g["type"]
            hit = False
            for idx, d in enumerate(detected):
                if idx in matched:
                    continue
                if d.type == gtype and d.text == g["text"] and d.start == g["start"] and d.end == g["end"]:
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

        # placeholder consistency for repeated exact gold values
        counts: dict[str, int] = {}
        for g in doc["gold"]:
            counts[g["text"]] = counts.get(g["text"], 0) + 1
        ent_by_text: dict[str, set[str]] = {}
        for d in detected:
            ph = getattr(d, "placeholder", None)
            if ph:
                ent_by_text.setdefault(d.text, set()).add(ph)
        for value, count in counts.items():
            if count > 1 and value in text:
                repeated_total += 1
                placeholders = ent_by_text.get(value, set())
                if value not in redaction.redacted_text and len(placeholders) == 1:
                    repeated_consistent += 1

        # alias consistency: alias placeholder equals full-name placeholder
        for pair in doc.get("gold_aliases") or []:
            alias, canonical = pair["alias"], pair["canonical"]
            if alias not in text or canonical not in text:
                continue
            alias_total += 1
            a_ph = ent_by_text.get(alias, set())
            c_ph = ent_by_text.get(canonical, set())
            if (alias not in redaction.redacted_text and canonical not in redaction.redacted_text
                    and len(a_ph) == 1 and a_ph == c_ph):
                alias_ok += 1

        # clinical anchor preservation
        rep = preservation_report(text, redaction.redacted_text)
        pres_anchors += int(rep["anchors"])
        pres_kept += int(rep["kept"])
        if rep["lost_items"]:
            pres_lost_items.extend(rep["lost_items"][:3])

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
            "repeated_values": repeated_total,
            "repeated_value_consistency": round(repeated_consistent / repeated_total, 4) if repeated_total else None,
            "alias_references": alias_total,
            "alias_consistency": round(alias_ok / alias_total, 4) if alias_total else None,
            "clinical_anchors": pres_anchors,
            "clinical_preservation_rate": round(pres_kept / pres_anchors, 4) if pres_anchors else None,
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
    v3_docs = build_v3_docs()
    detectors = {
        "v1": PHIDetector(types=ENTITY_TYPES_V1),
        "v2": PHIDetectorV2(),
        "v3": PHIDetectorV3(),
    }
    out: dict[str, Any] = {
        "schema_version": "3.0",
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "benchmarks": {},
        "notes": [
            "All documents are synthetic; names, values, .example domains, 555 phone numbers, "
            "P.O. Box addresses and documentation IP ranges (203.0.113.x) are invented.",
            "v1_benchmark (96 docs) and v2_benchmark (120 docs) are reused from the V1/V2 PHI "
            "benchmarks so V1, V2 and V3 are compared on the same documents.",
            "v3_benchmark is a new 120-document benchmark (24 per group) with no shared templates: "
            "multi_patient_alias, mixed_formats, structured_records, unexpected_contexts, "
            "narrative_unlabeled.",
            "Entity match = same type, exact value, exact span, one-to-one. Gold includes every "
            "occurrence of a value (repeated names count per occurrence).",
            "placeholder consistency = repeated exact gold values in a document get one placeholder; "
            "alias consistency = 'Mx. Surname' / 'Surname's' shares the full-name placeholder.",
            "clinical preservation = dose/vital/age<=89/room/lab/schedule anchors in the original "
            "text that survive redaction unchanged.",
            "PHI V1 does not know IP_ADDRESS, URL or AGE_OVER_89 and has no alias linking; it is "
            "expected to score lower on the V2/V3 benchmarks.",
            "Written by the same team on synthetic data; not a clinical de-identification dataset.",
        ],
    }
    for bench_name, docs in (("v1_benchmark", v1_docs), ("v2_benchmark", v2_docs), ("v3_benchmark", v3_docs)):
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
        for det in ("v1", "v2", "v3"):
            r = bench[det]
            o = r["overall"]
            print(f"  {det}: P {o['precision']} R {o['recall']} F1 {o['f1']} | redaction "
                  f"{o['redaction_accuracy']} leaks {o['redaction_leaks']} | tp {o['tp']} fp {o['fp']} fn {o['fn']} | "
                  f"repeat_cons {o['repeated_value_consistency']} alias {o['alias_consistency']} "
                  f"preserve {o['clinical_preservation_rate']}")
            for g, m in r["by_group"].items():
                print(f"     {g}: P {m['precision']} R {m['recall']} F1 {m['f1']} redaction {m['redaction_accuracy']}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the independent V1-vs-V2-vs-V3 PHI benchmark")
    parser.add_argument("--out", default=str(ROOT / "results" / "v3" / "metrics" / "phi_eval_v3.json"))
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
