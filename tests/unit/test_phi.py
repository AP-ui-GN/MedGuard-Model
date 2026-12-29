"""Unit tests: PHI detection, redaction and restoration."""
from __future__ import annotations

import pytest

from core.phi import ENTITY_TYPES, PHIDetector, detect_phi, redact_phi, restore_phi


@pytest.mark.parametrize("etype,text,value", [
    ("MRN", "Patient was seen today. MRN: 76291835. Follow up in three months.", "76291835"),
    ("MRN", "Record number: 4410-8821. Routine visit.", "4410-8821"),
    ("DOB", "Patient attended the clinic. DOB: 09/27/1974. Blood pressure normal.", "09/27/1974"),
    ("DOB", "Date of birth: 1974-09-27. Routine visit.", "1974-09-27"),
    ("PHONE", "Patient asked for a callback. Phone: (555) 010-2214. Front desk will call.", "(555) 010-2214"),
    ("EMAIL", "Patient sent a portal question. Email: marcus.bell@patient-mail.example.", "marcus.bell@patient-mail.example"),
    ("INSURANCE_ID", "Coverage verified. Member ID: HLT-9938271. Eligibility checked.", "HLT-9938271"),
    ("SSN", "Form completed. SSN: 123-45-6789. Filed with billing.", "123-45-6789"),
    ("ADDRESS", "Patient moved. Address: 742 Evergreen Terrace, Springfield, IL 62704.", "742 Evergreen Terrace, Springfield, IL 62704"),
    ("NAME", "Patient: Marcus Bell. Routine visit today.", "Marcus Bell"),
    ("NAME", "Consultation note for Caleb Mercer (MRN 76291835), 2027-02-03.", "Caleb Mercer"),
    ("NAME", "Patient Jane Doe attended the clinic.", "Jane Doe"),
])
def test_detects_entity_type(phi, etype, text, value):
    entities = phi.detect(text)
    matches = [e for e in entities if e.type == etype and e.text == value]
    assert matches, f"{etype} {value!r} not found in {entities}"
    ent = matches[0]
    assert text[ent.start:ent.end] == value


def test_redaction_and_restore_roundtrip(phi):
    text = (
        "Patient: Marcus Bell\nMRN: 4410-8821\nDOB: 03/14/1968\nPhone: (555) 010-2214\n"
        "Email: marcus.bell@patient-mail.example\nMember ID: HLT-9938271\n"
        "Address: 742 Evergreen Terrace, Springfield, IL 62704\nSSN: 123-45-6789\nContinue amlodipine."
    )
    result = phi.redact(text)
    assert {e.type for e in result.entities} == set(ENTITY_TYPES)
    for original in ["Marcus Bell", "4410-8821", "03/14/1968", "(555) 010-2214",
                     "marcus.bell@patient-mail.example", "HLT-9938271",
                     "742 Evergreen Terrace, Springfield, IL 62704", "123-45-6789"]:
        assert original not in result.redacted_text
    for placeholder in result.mapping:
        assert placeholder in result.redacted_text
    assert restore_phi(result.redacted_text, result.mapping) == text
    # Public entity copies never contain the raw value.
    for item in result.public_entities():
        assert "text" not in item
        assert set(item) == {"type", "start", "end", "placeholder"}


def test_same_type_entities_get_unique_placeholders(phi):
    text = "MRN: 76291835 and MRN: 10293847 on file."
    result = phi.redact(text)
    placeholders = [e.placeholder for e in result.entities]
    assert placeholders == ["[REDACTED_MRN_1]", "[REDACTED_MRN_2]"]
    assert set(result.mapping) == set(placeholders)
    assert restore_phi(result.redacted_text, result.mapping) == text


def test_plain_text_has_no_phi(phi):
    text = "Blood pressure 128/80. Continue amlodipine 5 mg daily. Call the clinic if dizziness gets worse."
    assert phi.detect(text) == []
    result = phi.redact(text)
    assert result.redacted_text == text
    assert result.mapping == {}


def test_empty_and_non_string_input(phi):
    assert phi.detect("") == []
    assert phi.redact("").redacted_text == ""


def test_non_name_phrases_are_not_names(phi):
    for text in ["patient: chest pain review", "patient: blood pressure stable", "for the clinic staff"]:
        types = [e.type for e in phi.detect(text)]
        assert "NAME" not in types, (text, phi.detect(text))


def test_entity_types_filter():
    detector = PHIDetector(types=["EMAIL"])
    entities = detector.detect("Patient: Marcus Bell. Email marcus.bell@patient-mail.example. MRN 4410-8821.")
    assert [e.type for e in entities] == ["EMAIL"]


def test_entities_do_not_overlap(phi):
    text = "Patient: Marcus Bell, 742 Evergreen Terrace, Springfield, IL 62704, phone (555) 010-2214."
    entities = phi.detect(text)
    ordered = sorted(entities, key=lambda e: e.start)
    for a, b in zip(ordered, ordered[1:]):
        assert a.end <= b.start


def test_module_level_helpers():
    text = "Patient: Marcus Bell. MRN 4410-8821."
    assert {e.type for e in detect_phi(text)} == {"NAME", "MRN"}
    redacted = redact_phi(text)
    assert "Marcus Bell" not in redacted.redacted_text
    assert "4410-8821" not in redacted.redacted_text
    assert restore_phi(redacted.redacted_text, redacted.mapping) == text


def test_restore_with_empty_mapping_is_noop():
    assert restore_phi("no placeholders", {}) == "no placeholders"
