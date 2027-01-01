"""Unit tests: MedGuard V4.2 PHI detector (joined labels, narrative names, contacts)."""
from __future__ import annotations

import pytest

from core.phi_v42 import PHIDetectorV42


@pytest.fixture(scope="module")
def phi42():
    return PHIDetectorV42()


def test_joined_multiple_labels_on_one_line(phi42):
    text = "Patient: Tamsin Yaxley\nMRN: 4025-6564DOB: 12/18/1948\nPhone: (555) 010-2214"
    ents = phi42.detect(text)
    by_type = {e.type: e.text for e in ents}
    assert "MRN" in by_type and "4025-6564" in by_type["MRN"]
    assert "DOB" in by_type and "12/18/1948" in by_type["DOB"]
    assert "PHONE" in by_type
    assert "NAME" in by_type
    red = phi42.redact(text).redacted_text
    for value in ("Tamsin Yaxley", "4025-6564", "12/18/1948", "(555) 010-2214"):
        assert value not in red


def test_inline_key_value_without_space_after_colon(phi42):
    text = "MRN:4025-6564 DOB:12/18/1948 Email: tamsin.yaxley@patient-mailbox.example"
    types = {e.type for e in phi42.detect(text)}
    assert {"MRN", "DOB", "EMAIL"} <= types


def test_docx_key_value_consecutive_lines(phi42):
    text = "field value insurance_id\nPLAN-1234567\nssn\n123-45-6789"
    ents = phi42.detect(text)
    by_type = {e.type: e.text for e in ents}
    assert by_type.get("INSURANCE_ID") == "PLAN-1234567"
    assert by_type.get("SSN") == "123-45-6789"


def test_narrative_unlabeled_names(phi42):
    text = ("Reviewed Priya Nandakumar in clinic. Tamsin Yaxley was seen by cardiology. "
            "Dr. Idris Quayle reviewed the note.")
    names = [e.text for e in phi42.detect(text) if e.type == "NAME"]
    assert "Priya Nandakumar" in names
    assert "Tamsin Yaxley" in names


def test_generic_clinic_contacts_not_redacted(phi42):
    text = ("Northvale Community Clinic administrative notice. Contact the clinic main line for general "
            "questions: (555) 010-9999 or frontdesk@northvale-clinic.example. Office hours are 08:00-17:00.")
    ents = phi42.detect(text)
    assert [e for e in ents if e.type in ("PHONE", "EMAIL")] == []
    red = phi42.redact(text).redacted_text
    assert "(555) 010-9999" in red
    assert "frontdesk@northvale-clinic.example" in red


def test_mixed_admin_keeps_patient_contact_drops_clinic_contact(phi42):
    text = ("Patient: Tamsin Yaxley\n"
            "Patient phone: (555) 010-2214\n"
            "Patient email: tamsin.yaxley@patient-mailbox.example\n"
            "Clinic main line: (555) 010-9999\n"
            "General questions: frontdesk@northvale-clinic.example")
    ents = phi42.detect(text)
    phones = [e.text for e in ents if e.type == "PHONE"]
    emails = [e.text for e in ents if e.type == "EMAIL"]
    assert "(555) 010-2214" in phones
    assert "(555) 010-9999" not in phones
    assert "tamsin.yaxley@patient-mailbox.example" in emails
    assert "frontdesk@northvale-clinic.example" not in emails
    red = phi42.redact(text).redacted_text
    assert "tamsin.yaxley@patient-mailbox.example" not in red
    assert "frontdesk@northvale-clinic.example" in red


def test_patient_contact_on_same_line_as_general_label_kept(phi42):
    text = "General questions: frontdesk@northvale-clinic.example | Patient email: tamsin@patient-mailbox.example"
    emails = [e.text for e in phi42.detect(text) if e.type == "EMAIL"]
    assert "tamsin@patient-mailbox.example" in emails


def test_patient_phone_not_suppressed_by_adjacent_clinic_line(phi42):
    # Audit regression: a clinic line on the next line must not drop a patient phone.
    text = "Patient: Tamsin Yaxley\nPhone: (555) 010-2214\nClinic main line: (555) 010-9999"
    phones = [e.text for e in phi42.detect(text) if e.type == "PHONE"]
    assert "(555) 010-2214" in phones
    assert "(555) 010-9999" not in phones
    red = phi42.redact(text).redacted_text
    assert "(555) 010-2214" not in red
    assert "(555) 010-9999" in red


def test_generic_clinic_address_not_redacted(phi42):
    text = "Northvale Community Clinic\n123 Main Street, Springfield, IL 62704\nOffice hours are 08:00-17:00."
    addresses = [e.text for e in phi42.detect(text) if e.type == "ADDRESS"]
    assert addresses == []
    assert "123 Main Street" in phi42.redact(text).redacted_text


def test_patient_home_address_still_redacted(phi42):
    text = "Patient: Tamsin Yaxley\nPatient address: 742 Evergreen Terrace, Springfield, IL 62704"
    addresses = [e.text for e in phi42.detect(text) if e.type == "ADDRESS"]
    assert any("742 Evergreen Terrace" in a for a in addresses)
    assert "742 Evergreen Terrace" not in phi42.redact(text).redacted_text


def test_empty_and_non_string_input(phi42):
    assert phi42.detect("") == []
    assert phi42.detect(None) == []  # type: ignore[arg-type]


def test_redaction_is_consistent_and_removes_phi(phi42):
    text = ("Patient: Tamsin Yaxley\nMRN: 4025-6564\nDOB: 12/18/1948\n"
            "Phone: (555) 010-2214\nEmail: tamsin.yaxley@patient-mailbox.example\n"
            "Continue amlodipine 5 mg daily and review in three months.")
    result = phi42.redact(text)
    assert result.redacted_text.count("[") >= 4
    assert "4025-6564" not in result.redacted_text
    assert "Tamsin Yaxley" not in result.redacted_text
    assert "Continue amlodipine 5 mg daily" in result.redacted_text
