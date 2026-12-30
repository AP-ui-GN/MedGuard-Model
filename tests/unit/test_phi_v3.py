"""Unit tests: PHI V3 consistent redaction, alias linking, structured formats, preservation."""
from __future__ import annotations

import re

import pytest

from core.phi import restore_phi
from core.phi_v3 import (ENTITY_TYPES, PHIDetectorV3, clinical_anchors, detect_phi_v3,
                         preservation_report, redact_phi_v3)


@pytest.fixture(scope="module")
def phi3():
    return PHIDetectorV3()


def test_entity_types_same_as_v2():
    assert len(ENTITY_TYPES) == 11
    assert "MRN" in ENTITY_TYPES and "AGE_OVER_89" in ENTITY_TYPES


def test_same_value_same_placeholder_and_different_values_differ(phi3):
    text = ("Patient: Marcus Bell (MRN 4410-8821, DOB 03/14/1968).\n"
            "Repeat MRN 4410-8821 on the label.\n"
            "Patient: Elena Vasquez (MRN 5821-4470, DOB 07/22/1975).")
    res = phi3.redact(text)
    placeholders = [m.group(0) for m in re.finditer(r"\[REDACTED_[A-Z_]+_\d+\]", res.redacted_text)]
    mrn_placeholders = [e.placeholder for e in res.entities if e.type == "MRN" and e.text == "4410-8821"]
    assert len(mrn_placeholders) == 2 and mrn_placeholders[0] == mrn_placeholders[1]
    other_mrn = [e.placeholder for e in res.entities if e.type == "MRN" and e.text == "5821-4470"]
    assert other_mrn and other_mrn[0] != mrn_placeholders[0]
    assert "[REDACTED_MRN_1]" in placeholders and "[REDACTED_MRN_2]" in placeholders
    assert "Marcus Bell" not in res.redacted_text and "Elena Vasquez" not in res.redacted_text


def test_narrative_aliases_link_to_full_name_placeholder(phi3):
    text = ("Patient: Marcus Bell (MRN 4410-8821, DOB 03/14/1968).\n"
            "Marcus Bell attended the clinic today. Mr. Bell reports improvement. "
            "Bell's follow-up is scheduled in two weeks. Ms. Bell was not present.")
    res = phi3.redact(text)
    assert "Mr. Bell" not in res.redacted_text and "Bell's" not in res.redacted_text
    assert "Marcus Bell" not in res.redacted_text
    # Mr. Bell and Bell's refer to the same person -> same NAME placeholder as the full name
    full_ph = [e.placeholder for e in res.entities if e.text == "Marcus Bell"]
    assert full_ph
    for alias in ("Mr. Bell", "Bell's"):
        phs = [e.placeholder for e in res.entities if e.text == alias]
        assert phs, f"alias {alias!r} not detected: {[e.text for e in res.entities]}"
        assert set(phs) == {full_ph[0]}, f"{alias}: {phs} vs {full_ph}"
    assert res.mapping[full_ph[0]] == "Marcus Bell"


def test_two_patients_with_different_surnames_do_not_share_placeholders(phi3):
    text = ("Patient: Marcus Bell (MRN 4410-8821). Patient: Elena Vasquez (MRN 5821-4470).\n"
            "Marcus Bell was seen first. Elena Vasquez was seen second. Mr. Bell left at noon. Ms. Vasquez waited.")
    res = phi3.redact(text)
    bell_ph = [e.placeholder for e in res.entities if e.text == "Marcus Bell"]
    vasquez_ph = [e.placeholder for e in res.entities if e.text == "Elena Vasquez"]
    assert bell_ph and vasquez_ph and bell_ph[0] != vasquez_ph[0]
    mr_bell = [e.placeholder for e in res.entities if e.text == "Mr. Bell"]
    ms_vasquez = [e.placeholder for e in res.entities if e.text == "Ms. Vasquez"]
    assert mr_bell and mr_bell[0] == bell_ph[0]
    assert ms_vasquez and ms_vasquez[0] == vasquez_ph[0]


def test_structured_json_labels_and_birth_date(phi3):
    text = '{"patient_name": "Marcus Bell", "mrn": "4410-8821", "birth date": "1968-03-14"}'
    types = {(e.type, e.text) for e in phi3.detect(text)}
    assert ("NAME", "Marcus Bell") in types
    assert ("MRN", "4410-8821") in types
    assert ("DOB", "1968-03-14") in types
    text2 = "The patient's MRN is 4410-8821 and the visit went well."
    assert any(e.type == "MRN" and e.text == "4410-8821" for e in phi3.detect(text2))


def test_table_columns_for_mrn_and_dob(phi3):
    text = ("MRN,NAME,DOB\n"
            "4410-8821,Marcus Bell,03/14/1968\n"
            "5821-4470,Elena Vasquez,07/22/1975\n")
    ents = phi3.detect(text)
    mrns = {e.text for e in ents if e.type == "MRN"}
    dobs = {e.text for e in ents if e.type == "DOB"}
    assert {"4410-8821", "5821-4470"} <= mrns
    assert {"03/14/1968", "07/22/1975"} <= dobs


def test_address_does_not_shadow_ssn_on_next_line(phi3):
    text = "Address: 742 Evergreen Terrace, Springfield, IL 62704\nSSN: 123-45-6789\nRoutine follow-up."
    ents = phi3.detect(text)
    assert any(e.type == "SSN" and e.text == "123-45-6789" for e in ents)
    assert any(e.type == "ADDRESS" for e in ents)
    assert all("\n" not in e.text for e in ents)


def test_obfuscated_email_and_po_box_and_turned_age(phi3):
    text = ("Contact the patient at marcus.bell[at]patient-mail[dot]example or write to "
            "PO Box 4410, Springfield, IL 62704. The patient turned 94 last week.")
    types = {e.type for e in phi3.detect(text)}
    assert {"EMAIL", "ADDRESS", "AGE_OVER_89"} <= types


def test_redaction_preserves_clinical_information_and_restores(phi3):
    text = ("Discharge note for Marcus Bell (MRN 4410-8821, DOB 03/14/1968).\n"
            "Continue amlodipine 5 mg daily. BP 128/80. A1c 7.2%. Room 412.\n"
            "Call (555) 010-2214 with questions.")
    res = phi3.redact(text)
    report = preservation_report(text, res.redacted_text)
    assert report["anchors"] > 0 and report["lost"] == 0 and report["preservation_rate"] == 1.0
    assert "5 mg daily" in res.redacted_text and "BP 128/80" in res.redacted_text and "Room 412" in res.redacted_text
    assert "03/14/1968" not in res.redacted_text
    anchors = clinical_anchors(text)
    assert {a["kind"] for a in anchors} >= {"dose", "vital", "lab_value", "room", "schedule"}
    restored = restore_phi(res.redacted_text, res.mapping)
    assert restored == text
    assert all(ph in res.redacted_text for ph in res.mapping)


def test_module_helpers():
    ents = detect_phi_v3("Patient: Marcus Bell. MRN 4410-8821.")
    assert any(e.type == "NAME" for e in ents) and any(e.type == "MRN" for e in ents)
    res = redact_phi_v3("Patient: Marcus Bell. MRN 4410-8821.")
    assert "[REDACTED_NAME_1]" in res.redacted_text and "Marcus Bell" not in res.redacted_text


def test_text_without_phi_unchanged(phi3):
    text = "Continue amlodipine 5 mg daily. Blood pressure 128/80. Follow up in two weeks."
    res = phi3.redact(text)
    assert res.entities == [] and res.redacted_text == text and res.mapping == {}
