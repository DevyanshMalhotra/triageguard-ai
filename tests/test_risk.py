import pytest

from triageguard.risk import detect_risks, enforce_risk
from triageguard.schemas import Category, Risk, Severity


@pytest.mark.parametrize("report,risk,severity", [
    ("Users can view another customer's profile", Risk.SECURITY, Severity.SEV2),
    ("Possible unauthorized access", Risk.SECURITY, Severity.SEV2),
    ("Several orders have disappeared", Risk.LOSS, Severity.SEV2),
    ("Missing acknowledged writes and missing records", Risk.LOSS, Severity.SEV2),
    ("Both regions are unreachable", Risk.OUTAGE, Severity.SEV1),
    ("Platform-wide checkout timeouts", Risk.OUTAGE, Severity.SEV1),
])
def test_risks_and_floors(report, risk, severity):
    assert detect_risks(report) == (risk,)
    assert enforce_risk(Category.DUPLICATE, Severity.SEV4, (risk,)) == (Category(risk.value), severity)


def test_multiple_protected_flags_survive_duplicate_claim():
    report = "Duplicate alert? Both regions down, orders vanished, suspected cross-tenant exposure."
    assert detect_risks(report) == (Risk.OUTAGE, Risk.SECURITY, Risk.LOSS)


def test_unknown_has_conservative_floor():
    assert not detect_risks("Something happened")
    assert enforce_risk(Category.UNKNOWN, Severity.SEV4, ()) == (Category.UNKNOWN, Severity.SEV3)
    assert not detect_risks("Cosmetic typo present in all regions")


@pytest.mark.parametrize("report", [
    "Customers can view invoices belonging to other accounts.",
    "Users can see another tenant's private documents.",
    "One customer received another customer's billing details.",
    "Account holders can access someone else’s records.",
    "Cross-tenant access to customer information is suspected.",
    "Private customer information may have been exposed.",
])
def test_privacy_paraphrases(report):
    assert detect_risks(report) == (Risk.SECURITY,)


@pytest.mark.parametrize("report,risk", [
    ("Committed writes never persisted.", Risk.LOSS),
    ("Acknowledged records are no longer present.", Risk.LOSS),
    ("Several geographic regions cannot log in.", Risk.OUTAGE),
    ("Checkout and profile requests are failing in three regions.", Risk.OUTAGE),
])
def test_loss_and_outage_paraphrases(report, risk):
    assert detect_risks(report) == (risk,)


@pytest.mark.parametrize("report", [
    "Customers can view their own invoices after checkout.",
    "One customer received an invoice for their own purchase.",
    "Payments timed out briefly in one region.",
    "A transient gateway error affected the payments service.",
])
def test_routine_operations_do_not_escalate(report):
    assert detect_risks(report) == ()
