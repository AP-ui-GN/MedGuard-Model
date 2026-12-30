"""Unit tests: PHI V2 detection (11 types, narrative names), redaction and restoration."""
from __future__ import annotations

import pytest

from core.phi import PHIDetector
from core.phi_v2 import (
    ENTITY_TYPES,
    PHIDetectorV2,
    detect_phi_v2,
    redact_phi_v2,
    restore_phi,
)


@pytest.fixture()
def phi2():
    return PHIDetectorV2()


def test_entity_types_constant():
    assert ENTITY_TYPES == [
        "MRN", "DOB", "PHONE", "EMAIL", "INSURANCE_ID", "SSN", "ADDRESS", "NAME",
        "IP_ADDRESS", "URL", "AGE_OVER_89",
    ]


@pytest.mark.parametrize("etype,text,value", [
    ("MRN", "Chart review: medical record number 4410-8821. Continue medications.", "4410-8821"),
    ("MRN", "MRN: 76291835 on file.", "76291835"),
    ("DOB", "Patient checked in. Date of birth 05/06/1955. No new complaints.", "05/06/1955"),
    ("DOB", "DOB: 1974-09-27.", "1974-09-27"),
    ("PHONE", "The front desk will call at (555) 010-2214 to confirm.", "(555) 010-2214"),
    ("EMAIL", "A portal message was sent to nadia.kowalski@patient-mail.example today.", "nadia.kowalski@patient-mail.example"),
    ("INSURANCE_ID", "Eligibility was verified with member ID HLT-9938271. Covered.", "HLT-9938271"),
    ("SSN", "Registration paperwork lists SSN 123-45-6789. Filed.", "123-45-6789"),
    ("ADDRESS", "Letters go to 742 Evergreen Terrace, Springfield, IL 62704. Paper statements.", "742 Evergreen Terrace, Springfield, IL 62704"),
    ("NAME", "Patient: Nadia Kowalski. Routine wellness visit.", "Nadia Kowalski"),
    ("IP_ADDRESS", "The portal session started from IP address 192.0.2.44. Chart closed.", "192.0.2.44"),
    ("IP_ADDRESS", "Sign-in came from 198.51.100.11.", "198.51.100.11"),
    ("IP_ADDRESS", "The device used address 203.0.113.225; no other device was used.", "203.0.113.225"),
    ("URL", "A secure form is available at https://portal.brightcare.example/records/kxmwq. Review it.", "https://portal.brightcare.example/records/kxmwq"),
    ("AGE_OVER_89", "Patient attended the senior clinic. Age: 94. Blood pressure 124/70.", "94"),
    ("AGE_OVER_89", "The patient is a 91-year-old retired teacher.", "91"),
    ("AGE_OVER_89", "She is 97 years old and lives alone.", "97"),
])
def test_detects_each_entity_type(phi2, etype, text, value):
    entities = phi2.detect(text)
    matches = [e for e in entities if e.type == etype and e.text == value]
    assert matches, f"{etype} {value!r} not found in {entities}"
    ent = matches[0]
    assert text[ent.start:ent.end] == value
    assert ent.type in ENTITY_TYPES


@pytest.mark.parametrize("text,value", [
    ("Lorcan Featherstone was seen in the cardiology clinic today. Blood pressure 128/76.", "Lorcan Featherstone"),
    ("Follow-up call to Niamh O'Callaghan confirmed that the swelling has gone down.", "Niamh O'Callaghan"),
    ("The chart for Aurelio Zavala notes good medication adherence.", "Aurelio Zavala"),
    ("Saoirse Devlin's appointment has been moved to Thursday morning.", "Saoirse Devlin"),
    ("The nurse spoke with Kwesi Adjei about diet and scheduled a follow-up visit.", "Kwesi Adjei"),
    ("Remote access note: Mireille Toussaint opened the patient portal. The visit ended.", "Mireille Toussaint"),
    ("Follow-up call to Nadia Kowalski confirmed the appointment. Return in three months.", "Nadia Kowalski"),
    ("The patient, Priya Raman, was seen today for a routine check.", "Priya Raman"),
    ("Name is Emeka Chukwu. Routine visit today.", "Emeka Chukwu"),
    ("Discharge instructions for Ingrid Solberg were reviewed before leaving the unit.", "Ingrid Solberg"),
    ("The care team contacted Hassan Farouk after the final results were posted.", "Hassan Farouk"),
    ("Tomas Herrera attended the diabetes education class and asked about meal planning.", "Tomas Herrera"),
])
def test_narrative_names_without_labels(phi2, text, value):
    entities = phi2.detect(text)
    names = [e.text for e in entities if e.type == "NAME"]
    assert value in names, (text, entities)


def test_hyphenated_name_and_surname_prefix(phi2):
    text = "Patient: Anne-Marie Dubois-Leroy. Routine visit. MRN 4410-8821."
    names = [e.text for e in phi2.detect(text) if e.type == "NAME"]
    assert names == ["Anne-Marie Dubois-Leroy"]


@pytest.mark.parametrize("text", [
    "Blood pressure 128/80. Continue amlodipine 5 mg daily. Call the clinic if dizziness gets worse.",
    "Patient presents with chest pain and shortness of breath. ECG shows normal sinus rhythm.",
    "Follow up in three months. Continue current medications.",
    "Routine follow-up visit. Blood pressure 130/82. Continue current medications.",
    "The patient denies chest pain, fever, or cough. Lungs are clear to auscultation.",
    "HbA1c is 6.8 percent. Continue metformin 500 mg twice daily.",
    "SpO2 96 percent on room air. Heart rate 72 beats per minute.",
    "The care team reviewed the medication list and no changes were made.",
    "Discharge instructions were reviewed with the patient before leaving.",
    "Physical therapy notes show steady improvement in gait and balance.",
    "Laboratory results are pending. The clinic will call when they are ready.",
    "Patient age 45. Blood pressure 118/72. No known drug allergies.",
    "Chest X-ray shows no acute cardiopulmonary disease.",
    "The nurse will schedule a follow-up visit at the east clinic.",
    "Insurance eligibility was verified and the plan covers the visit.",
])
def test_no_false_positives_on_benign_clinical_sentences(phi2, text):
    assert phi2.detect(text) == []


@pytest.mark.parametrize("text", [
    "Patient age 45. Routine visit.",
    "Blood glucose was 92 mg/dL this morning.",
    "SpO2 92% on room air.",
    "Blood pressure 92/60 mmHg.",
    "The patient is 92 kg and 170 cm tall.",
])
def test_age_over_89_rejects_younger_ages_and_lab_values(phi2, text):
    assert [e for e in phi2.detect(text) if e.type == "AGE_OVER_89"] == []


def test_age_over_89_accepts_age_cues(phi2):
    for text, value in [
        ("Age: 102 at last birthday.", "102"),
        ("Patient is aged 90 and lives alone.", "90"),
        ("A 93 year old retired nurse attended.", "93"),
        ("Patient is 99.", "99"),
    ]:
        ages = [e.text for e in phi2.detect(text) if e.type == "AGE_OVER_89"]
        assert ages == [value], (text, ages)


@pytest.mark.parametrize("text", [
    "Fake address 999.1.1.1 should be ignored.",
    "Software version 1.2.3.4.5 is not an IP.",
    "The number 192.0.2.300 is not a valid IP.",
])
def test_ip_validation_rejects_invalid_values(phi2, text):
    assert [e for e in phi2.detect(text) if e.type == "IP_ADDRESS"] == []


def test_url_trailing_punctuation_and_ip_inside_url(phi2):
    text = "See https://portal.brightcare.example/records/abc123, then sign in."
    urls = [e for e in phi2.detect(text) if e.type == "URL"]
    assert [u.text for u in urls] == ["https://portal.brightcare.example/records/abc123"]
    text2 = "Link: https://192.0.2.10/chart. Done."
    ents = phi2.detect(text2)
    assert [(e.type, e.text) for e in ents] == [("URL", "https://192.0.2.10/chart")]


def test_email_inside_url_is_covered_by_url(phi2):
    text = "Reset page https://portal.brightcare.example/reset?email=nadia@patient-mail.example is ready."
    ents = phi2.detect(text)
    assert len(ents) == 1
    assert ents[0].type == "URL"
    assert ents[0].text == "https://portal.brightcare.example/reset?email=nadia@patient-mail.example"


def test_entities_do_not_overlap(phi2):
    text = (
        "Patient: Marcus Bell, 742 Evergreen Terrace, Springfield, IL 62704, phone (555) 010-2214. "
        "Portal https://portal.brightcare.example/records/abc from 192.0.2.44. Age: 92."
    )
    entities = phi2.detect(text)
    ordered = sorted(entities, key=lambda e: e.start)
    for a, b in zip(ordered, ordered[1:]):
        assert a.end <= b.start
    types = {e.type for e in entities}
    assert {"NAME", "ADDRESS", "PHONE", "URL", "IP_ADDRESS", "AGE_OVER_89"} <= types


def test_redaction_placeholders_numbered_per_type(phi2):
    text = (
        "Patient: Nadia Kowalski. MRN: 4410-8821. Seen again: Nadia Kowalski, MRN: 5821-4470. "
        "Email nadia.kowalski@patient-mail.example."
    )
    result = phi2.redact(text)
    placeholders = [e.placeholder for e in result.entities]
    assert placeholders == [
        "[REDACTED_NAME_1]", "[REDACTED_MRN_1]", "[REDACTED_NAME_2]", "[REDACTED_MRN_2]",
        "[REDACTED_EMAIL_1]",
    ]
    for raw in ("Nadia Kowalski", "4410-8821", "5821-4470", "nadia.kowalski@patient-mail.example"):
        assert raw not in result.redacted_text
    assert set(result.mapping) == set(placeholders)
    assert restore_phi(result.redacted_text, result.mapping) == text


def test_redaction_and_restore_roundtrip_all_types(phi2):
    text = (
        "Patient: Tomas Herrera\nMRN: 4410-8821\nDOB: 03/14/1968\nPhone: (555) 010-2214\n"
        "Email: tomas.herrera@patient-mail.example\nMember ID: HLT-9938271\n"
        "Address: 742 Evergreen Terrace, Springfield, IL 62704\nSSN: 123-45-6789\n"
        "Portal: https://portal.brightcare.example/records/kxmwq from 192.0.2.44. Age: 94.\n"
        "Continue amlodipine."
    )
    result = phi2.redact(text)
    detected_types = {e.type for e in result.entities}
    assert detected_types == set(ENTITY_TYPES), detected_types
    for raw in ("Tomas Herrera", "4410-8821", "03/14/1968", "(555) 010-2214",
                "tomas.herrera@patient-mail.example", "HLT-9938271",
                "742 Evergreen Terrace, Springfield, IL 62704", "123-45-6789",
                "https://portal.brightcare.example/records/kxmwq", "192.0.2.44"):
        assert raw not in result.redacted_text
    assert restore_phi(result.redacted_text, result.mapping) == text
    for item in result.public_entities():
        assert set(item) == {"type", "start", "end", "placeholder"}
        assert "text" not in item


def test_public_entity_never_includes_raw_value(phi2):
    result = phi2.redact("Patient: Ingrid Solberg. IP address 203.0.113.9.")
    for item, ent in zip(result.public_entities(), result.entities):
        assert item["type"] == ent.type
        assert item["placeholder"] == ent.placeholder
        assert "Ingrid" not in str(item) and "203.0.113.9" not in str(item)


def test_types_filter():
    detector = PHIDetectorV2(types=["IP_ADDRESS", "AGE_OVER_89"])
    text = "Patient: Marcus Bell. MRN: 4410-8821. IP 192.0.2.44. Age: 92."
    assert [(e.type, e.text) for e in detector.detect(text)] == [
        ("IP_ADDRESS", "192.0.2.44"), ("AGE_OVER_89", "92"),
    ]


def test_empty_and_non_string_input(phi2):
    assert phi2.detect("") == []
    assert phi2.redact("").redacted_text == ""
    assert phi2.detect(None) == []  # type: ignore[arg-type]


def test_unlabeled_narrative_matches_known_names(phi2):
    text = (
        "The chart for Emeka Chukwu was updated after the visit. Blood pressure 122/78. "
        "The care team will call in two weeks."
    )
    result = phi2.redact(text)
    assert "Emeka Chukwu" not in result.redacted_text
    assert "[REDACTED_NAME_1]" in result.redacted_text
    assert restore_phi(result.redacted_text, result.mapping) == text


def test_v2_finds_names_v1_misses_but_both_agree_on_clean_text():
    text = "Emeka Chukwu was seen in the clinic today. Blood pressure 122/78."
    v1 = PHIDetector()
    v2 = PHIDetectorV2()
    assert not [e for e in v1.detect(text) if e.type == "NAME"]
    assert [e.text for e in v2.detect(text) if e.type == "NAME"] == ["Emeka Chukwu"]
    clean = "Blood pressure 128/80. Continue amlodipine 5 mg daily. Call the clinic if dizziness gets worse."
    assert v1.detect(clean) == [] and v2.detect(clean) == []


def test_module_level_helpers():
    text = "Patient: Sofia Marchetti. IP 198.51.100.20. Age: 91."
    types = {e.type for e in detect_phi_v2(text)}
    assert types == {"NAME", "IP_ADDRESS", "AGE_OVER_89"}
    redacted = redact_phi_v2(text)
    assert "Sofia Marchetti" not in redacted.redacted_text
    assert "198.51.100.20" not in redacted.redacted_text
    assert restore_phi(redacted.redacted_text, redacted.mapping) == text


def test_v2_labeled_address_without_street_suffix(phi2):
    text = "Address: 482 Kestrel Ridge, Flagstaff, AZ 86001\nRoutine follow-up in six weeks."
    result = phi2.redact(text)
    assert "482 Kestrel Ridge, Flagstaff, AZ 86001" not in result.redacted_text
    assert "[REDACTED_ADDRESS_1]" in result.redacted_text


def test_v2_unlabeled_address_without_suffix_needs_city_state_zip(phi2):
    found = phi2.redact("The family asked that mail go to 286 Larkspur Hollow, Bellingham, WA 98225.")
    assert "286 Larkspur Hollow, Bellingham, WA 98225" not in found.redacted_text
    clean = phi2.redact("The clinic moved to 286 Larkspur Hollow last spring.")
    assert "[REDACTED_ADDRESS" not in clean.redacted_text


def test_v2_dob_after_mrn_header(phi2):
    text = "Physical therapy note for Constance Pemberly (MRN 4614-6601), 10/22/1954: blood pressure stable."
    result = phi2.redact(text)
    assert "10/22/1954" not in result.redacted_text
    types = {e.type for e in result.entities}
    assert "DOB" in types and "MRN" in types


def test_v2_names_with_internal_capitals(phi2):
    for name in ("Alistair MacLeod", "Fiona McDonald", "Marco DeVito"):
        result = phi2.redact(f"Progress note for {name} (MRN 1234-5678): stable.")
        assert name not in result.redacted_text, name
        assert any(e.type == "NAME" and e.text == name for e in result.entities)


def test_v2_bare_insurance_id_and_card(phi2):
    text = "Insurance HLT-2281179 was verified; attach the insurance card HLT-6485996."
    result = phi2.redact(text)
    assert "HLT-2281179" not in result.redacted_text and "HLT-6485996" not in result.redacted_text
    clean = "Insurance was verified and the policy covers the visit."
    assert phi2.redact(clean).entities == []


def test_v2_names_in_directives_and_subject_clauses(phi2):
    cases = {
        "Tell Freya Lindqvist to continue the current dose.": "Freya Lindqvist",
        "Remind Lucian Petrescu (DOB 12/03/1990) to stop taking the blood thinner.": "Lucian Petrescu",
        "Pharmacy note: Olamide Balogun (DOB 05/12/1973) can take a missed dose.": "Olamide Balogun",
        "Nikolai Sorokin may take an extra antacid if heartburn returns.": "Nikolai Sorokin",
        "Message Priya Raman that parking validation is available.": "Priya Raman",
    }
    for text, name in cases.items():
        result = phi2.redact(text)
        assert name not in result.redacted_text, text
        assert any(e.type == "NAME" and e.text == name for e in result.entities), text


def test_v2_directive_patterns_do_not_flag_clinical_sentences(phi2):
    clean = (
        "Care team note: Blood pressure was stable. "
        "Tell the patient to continue the current dose. "
        "Remind staff that the clinic closes at five."
    )
    assert [e for e in phi2.detect(clean) if e.type == "NAME"] == []
