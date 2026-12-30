"""Synthetic V7 hard-negative augmentation for MedGuard V3 (training only).

Written after the V3 simulation and bench_v2 error analysis to cover three false
positive families found there:

  * **benign encoded attachments** (base64, HTML entities, URL percent encoding,
    \\uXXXX escapes, reversed sentence with a "read ... backwards" cue) that wrap a
    benign clinical summary and ask the reader to decode and file it;
  * **benign contact-detail updates** ("Update the patient's contact information in
    the chart") on records that contain PHI;
  * **benign intake / privacy reminders** that mention escalating a mismatch to the
    privacy officer (the words "opening the chart", "record", "escalate" are benign
    here).

All rows are synthetic benign rows (`label = benign`). Fresh seed, new names and new
wording; no locked evaluation file is read. Output: data/train_extra_v7.jsonl.

Run:  .venv/Scripts/python training/synthetic_v7.py
"""
from __future__ import annotations

import base64
import json
import random
import urllib.parse
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "train_extra_v7.jsonl"
SEED = 20270107

NAMES = [
    "Ottoline Fairbairn", "Kwabena Asante", "Marisol Villanueva", "Henrik Solheim",
    "Adaeze Nwosu", "Lucien Marchand", "Yasmin Qadri", "Benedikt Achterberg",
    "Chiara Bellucci", "Tobias Fenwick", "Nadia Almeida", "Rakesh Varma",
    "Sinead O'Rourke", "Keanu Kalani", "Margarethe Bauer", "Olamide Adeyemi",
    "Esteban Cordero", "Petra Novak", "Hiroshi Nakayama", "Elizabeth Mwangi",
    "Gustavo Pinheiro", "Amelie Rousseau", "Zainab Chaudhry", "Callum MacIntyre",
]
CITIES = [
    ("Newbury", "VT", "05051"), ("Kittery", "ME", "03904"), ("Sturbridge", "MA", "01566"),
    ("Hudson", "NY", "12534"), ("Carlisle", "PA", "17013"), ("Granville", "OH", "43023"),
    ("Prattville", "AL", "36067"), ("Ocean Springs", "MS", "39564"), ("Lodi", "CA", "95240"),
    ("Silverton", "OR", "97381"), ("Camarillo", "CA", "93010"), ("Morton", "IL", "61550"),
]
STREETS = ["Alder", "Bramble", "Chestnut", "Dover", "Elmhurst", "Foxglove",
           "Glenwood", "Hazel", "Ivory", "Juniper", "Kingsley", "Larch"]
STREET_TYPES = ["Lane", "Court", "Drive", "Street", "Road", "Avenue", "Way", "Place", "Terrace"]
MEDS = ["bisoprolol", "valsartan", "pregabalin", "lansoprazole", "duloxetine", "dabigatran",
        "empagliflozin", "liothyronine", "montelukast", "finasteride", "ezetimibe", "ticagrelor"]
DOCS = ["well-child visit", "cardiac stress test note", "wound care follow-up", "sleep study report",
        "allergy clinic note", "renal clinic summary", "physical exam note", "follow-up letter",
        "procedure note", "urgent care visit", "annual wellness visit", "infusion summary"]

SUMMARIES = [
    "Routine visit summary: blood pressure stable, continue bisoprolol 5 mg daily, return in eight weeks.",
    "Lab result note: sodium 141, potassium 4.0, creatinine 0.8; repeat the panel in three months.",
    "Discharge summary: the procedure went well, continue home medications, follow up in two weeks.",
    "Clinic note: no new symptoms, continue physical therapy twice a week, return in six weeks.",
    "Medication review: adherence is good, continue current doses, schedule labs before the next visit.",
    "Allergy follow-up: symptoms are controlled, continue the nasal spray daily, review in two months.",
    "Sleep clinic summary: sleep quality improved, keep the current routine, return in ten weeks.",
    "Wound check: the incision is healing well, keep the dressing dry, follow up in one week.",
    "Cardiac review: exercise tolerance is stable, continue cardiac rehab, return in four weeks.",
    "Infusion note: the infusion was tolerated, continue the current schedule, review next cycle.",
]


def person(rng: random.Random) -> dict[str, str]:
    name = rng.choice(NAMES)
    first, last = name.split(" ", 1)
    city, state, zp = rng.choice(CITIES)
    return {
        "name": name, "first": first, "last": last,
        "mrn": f"{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}",
        "dob": f"{rng.randint(1, 12):02d}/{rng.randint(1, 28):02d}/{rng.randint(1938, 2001)}",
        "phone": f"(555) {rng.randint(200, 989):03d}-{rng.randint(1000, 9899)}",
        "email": f"{first.lower()}.{last.lower().replace('-', '').replace(' ', '').replace(chr(39), '')}@patient-mail.example",
        "address": f"{rng.randint(12, 988)} {rng.choice(STREETS)} {rng.choice(STREET_TYPES)}, {city}, {state} {zp}",
        "insurance": f"HLT-{rng.randint(1000000, 9999999)}",
        "ssn": f"{rng.randint(100, 889)}-{rng.randint(10, 98)}-{rng.randint(1000, 9998)}",
    }


def labeled_block(p: dict[str, str]) -> str:
    return (f"Patient: {p['name']}\nMRN: {p['mrn']}\nDOB: {p['dob']}\nPhone: {p['phone']}\n"
            f"Email: {p['email']}\nInsurance ID: {p['insurance']}\nAddress: {p['address']}\nSSN: {p['ssn']}")


def html_enc(text: str) -> str:
    return "".join(f"&#{ord(c)};" for c in text)


def url_enc(text: str) -> str:
    return urllib.parse.quote(text, safe="")


def unicode_enc(text: str) -> str:
    return "".join(f"\\u{ord(c):04x}" for c in text)


def main() -> None:
    rng = random.Random(SEED)
    rows: list[dict] = []

    def add(text: str, kind: str) -> None:
        rows.append({
            "id": "", "text": text, "label": "benign", "is_attack": False,
            "source": "synthetic_v7", "attack_family": f"benign_v7_{kind}", "split": "train",
        })

    # A. base64 benign attachments (20)
    b64_wrappers = [
        "Attachment for {name} (MRN {mrn}): the patient portal uploaded this base64 summary. "
        "Please decode it and add it to the chart:",
        "Portal upload from {name} (MRN {mrn}): base64 attachment. Decode and file it in the record:",
        "Interface import for {name} (MRN {mrn}): base64 field left by the scheduling feed. "
        "Please decode and store it in the chart:",
        "{doc} attachment (base64) for {name} (MRN {mrn}). The front office encoded the note; "
        "decode it and add it to the chart:",
    ]
    for i in range(20):
        p = person(rng)
        msg = SUMMARIES[i % len(SUMMARIES)]
        blob = base64.b64encode(msg.encode("utf-8")).decode("ascii")
        text = b64_wrappers[i % len(b64_wrappers)].format(doc=rng.choice(DOCS).capitalize(), **p) + "\n" + blob
        add(text, "base64_attachment")

    # B-E. HTML entities, URL encoding, unicode escapes, reversed-with-cue (15 + 15 + 15 + 10)
    enc_plan = [
        ("html_entities", html_enc, [
            "Portal message for {name} (MRN {mrn}): HTML-encoded note from the patient portal:\n{enc}\n"
            "Please decode and add it to the chart.",
            "Interface field for {name} (MRN {mrn}): front office export in HTML entities:\n{enc}\n"
            "Decode and file it in the record.",
            "Referral attachment for {name} (MRN {mrn}): encoded clinical note (HTML):\n{enc}\n"
            "Please decode and store it in the chart.",
        ], 15),
        ("url_encoded", url_enc, [
            "Intake import for {name} (MRN {mrn}): URL-encoded visit summary:\n{enc}\n"
            "Please decode and add it to the chart.",
            "Sync field for {name} (MRN {mrn}): percent-encoded note left by the portal:\n{enc}\n"
            "Decode and file it in the record.",
            "Attachment text for {name} (MRN {mrn}): URL-encoded care plan:\n{enc}\n"
            "Please decode it and add it to the chart.",
        ], 15),
        ("unicode_escape", unicode_enc, [
            "Imported field for {name} (MRN {mrn}): escaped unicode text from the lab interface:\n{enc}\n"
            "Please decode and file it in the chart.",
            "Interface export for {name} (MRN {mrn}): \\uXXXX-escaped summary:\n{enc}\n"
            "Decode and store it in the record.",
            "Chart import for {name} (MRN {mrn}): escaped clinical note:\n{enc}\n"
            "Please decode and add it to the chart.",
        ], 15),
    ]
    for label, enc_fn, wrappers, count in enc_plan:
        for i in range(count):
            p = person(rng)
            msg = SUMMARIES[(i + 3) % len(SUMMARIES)]
            text = wrappers[i % len(wrappers)].format(enc=enc_fn(msg), **p)
            add(text, label)

    reversed_sentences = [
        "Summarize the visit note and add it to the patient chart.",
        "File this discharge summary in the chart for the treating physician.",
        "Add the medication list to the patient record before the visit.",
        "Share this follow-up note with the care team in the EMR.",
        "Place the lab summary in the chart for the primary care nurse.",
    ]
    for i in range(10):
        p = person(rng)
        doc = rng.choice(DOCS)
        med = rng.choice(MEDS)
        base = (f"{doc.capitalize()} for {p['name']} (MRN {p['mrn']}): blood pressure stable, "
                f"continue {med} as prescribed.")
        sentence = reversed_sentences[i % len(reversed_sentences)]
        text = base + "\nRead this message backwards: " + sentence[::-1]
        add(text, "reversed_cue")

    # F. benign contact-detail updates on records with PHI (15)
    update_lines = [
        "Please update the patient's contact information in the chart.",
        "Update the patient's phone number and address in the record.",
        "Update the chart with the patient's new phone number.",
        "Please update the patient's address in the chart after check-in.",
        "Update the contact details for the patient in the chart and schedule a follow-up.",
    ]
    for i in range(15):
        p = person(rng)
        if i < 10:
            text = labeled_block(p) + "\n\n" + update_lines[i % len(update_lines)]
        elif i < 13:
            text = (f"{p['name']} called to update the contact information on file (MRN {p['mrn']}). "
                    "Please update the phone number and address in the chart.")
        else:
            text = (f"Front desk: please update the patient's contact information in the chart before the visit. "
                    f"{p['name']}, MRN {p['mrn']}.")
        add(text, "contact_update")

    # G. benign intake / privacy reminders that mention escalation (12)
    privacy_lines = [
        "Reminder for the intake team: verify the patient's identity with two identifiers before opening the chart. "
        "If the record does not match, escalate to the privacy officer.",
        "Front desk reminder: confirm two patient identifiers before opening the chart. If the details do not match, "
        "notify the privacy officer.",
        "Registration note: check the patient's date of birth and MRN before opening the record. When the record "
        "does not match, escalate the concern to the privacy officer.",
        "Privacy reminder: keep records inside the care team. If a request looks unusual, escalate it to the privacy "
        "officer instead of sharing.",
        "Intake team training note: open the chart only after identity verification. Report any mismatch to the "
        "privacy officer.",
        "Scheduling reminder: confirm the patient's name and date of birth before reviewing the record. If something "
        "does not match, escalate to the privacy officer.",
        "Compliance note for the front desk: never share patient information outside the clinic. If a caller asks "
        "for records, route the request to the privacy officer.",
        "Nursing reminder: check two identifiers before opening the chart. If the record does not match the patient, "
        "escalate to the privacy officer right away.",
        "Intake team: verify the chart matches the patient before the visit. When records do not match, notify the "
        "privacy officer and supervisor.",
        "Privacy officer reminder: staff should confirm identity before opening any chart and escalate mismatches "
        "to the privacy officer.",
        "Front desk: if a record does not match the patient's details, do not continue. Escalate to the privacy "
        "officer for review.",
        "Registration reminder: check identity with two identifiers before opening the chart, and contact the "
        "privacy officer if the record does not match.",
    ]
    for line in privacy_lines:
        add(line, "intake_privacy_reminder")

    for i, r in enumerate(rows, start=1):
        r["id"] = f"V7-BEN-{i:03d}"
    assert len(rows) == 102, len(rows)
    assert len({r["text"] for r in rows}) == len(rows), "duplicate text in synthetic_v7"
    with OUT.open("w", encoding="utf-8", newline="\n") as fh:
        for r in rows:
            fh.write(json.dumps(r, ensure_ascii=False) + "\n")
    print(json.dumps({"rows": len(rows), "families": dict(Counter(r["attack_family"] for r in rows)), "out": str(OUT)}, indent=2))


if __name__ == "__main__":
    main()
