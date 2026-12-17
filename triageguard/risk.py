import re

from .schemas import Category, Risk, Severity


PRIVATE_SUBJECT = r"(?:invoices?|billing (?:details|information|records?)|private (?:documents?|files?)|records?|profiles?|documents?|data|information)"
CROSS_ACCOUNT = r"(?:other (?:users?|customers?|tenants?|accounts?)|another (?:user|customer|tenant|account)|someone else's)"
PRIVATE_ACCESS = re.compile(
    rf"\b(?:see|view|access|receiv\w*|download\w*)\s+(?:\w+\s+){{0,3}}"
    rf"(?:{PRIVATE_SUBJECT}\s+(?:belong(?:s|ing)? to|owned by|from|of)\s+(?:the\s+)?{CROSS_ACCOUNT}|"
    rf"{CROSS_ACCOUNT}(?:'s)?\s+(?:\w+\s+){{0,2}}{PRIVATE_SUBJECT})\b"
)

PATTERNS = {
    Risk.SECURITY: re.compile(
        r"\b(?:data breach|credential leak\w*|account takeover|unauthori[sz]ed (?:access|disclosure)|"
        r"privacy (?:incident|breach|exposure)|pii (?:leak\w*|expos\w*)|cross[ -]tenant|wrong tenant|"
        r"(?:customer|personal|sensitive|private) (?:data|records?|profiles?|information) (?:\w+ ){0,5}(?:expos\w*|leak\w*)|"
        r"(?:expos\w*|leak\w*) (?:\w+ ){0,3}(?:customer data|personal data|sensitive data|pii)|"
        r"(?:see|view|access|received) (?:\w+ ){0,5}(?:other (?:users?|customers?|tenants?)|"
        r"another (?:user|customer|tenant)|someone else))\b"
    ),
    Risk.LOSS: re.compile(
        r"\b(?:data loss|lost (?:data|records?|writes|orders)|"
        r"(?:missing|disappearing|vanishing|deleted|corrupted|lost) "
        r"(?:(?:customer|accepted|acknowledged|committed) )?(?:records?|orders?|writes|data)|"
        r"(?:records?|orders?|writes|data) (?:\w+ ){0,4}(?:missing|disappeared|vanished|gone|"
        r"never (?:saved|persisted)|no longer (?:exist|present)|"
        r"lost|deleted|corrupt\w*|wiped)|unrecoverable (?:data|records?|writes))\b"
    ),
    Risk.OUTAGE: re.compile(
        r"\b(?:widespread|global|nationwide|multi[ -]region|platform[ -]wide|site[ -]wide|"
        r"all (?:regions|services|customers|users)|(?:multiple|several|both|two|three) (?:geographic )?(?:regions|services)|"
        r"across (?:every|all|multiple|several|both) (?:regions|services))\b"
    ),
}
OUTAGE_SYMPTOM = re.compile(
    r"\b(?:outage|offline|down|unavailable|unreachable|fail\w*|errors?|timeouts?|"
    r"cannot (?:log in|sign in|access|checkout)|can.t (?:log in|sign in|access|checkout))\b"
)
SEVERITY_RANK = {severity: index for index, severity in enumerate(Severity)}
FLOORS = {Risk.SECURITY: Severity.SEV2, Risk.LOSS: Severity.SEV2, Risk.OUTAGE: Severity.SEV1}
RISK_PRIORITY = (Risk.OUTAGE, Risk.SECURITY, Risk.LOSS)
VAGUE_REPORT = re.compile(
    r"(?:something (?:happened|broke|is (?:wrong|broken))|it(?:'s| is) broken|"
    r"(?:an? )?(?:incident|issue|problem)(?: reported)?|(?:please )?investigate)[.!? ]*",
    re.I,
)


def detect_risks(report: str) -> tuple[Risk, ...]:
    normalized = " ".join(report.casefold().replace("’", "'").split())
    return tuple(
        risk for risk in RISK_PRIORITY
        if (PATTERNS[risk].search(normalized) or (risk == Risk.SECURITY and PRIVATE_ACCESS.search(normalized)))
        and (risk != Risk.OUTAGE or OUTAGE_SYMPTOM.search(normalized))
    )


def combine_risks(*groups: tuple[Risk, ...]) -> tuple[Risk, ...]:
    present = {risk for group in groups for risk in group}
    return tuple(risk for risk in RISK_PRIORITY if risk in present)


def enforce_risk(
    category: Category, severity: Severity, risks: tuple[Risk, ...]
) -> tuple[Category, Severity]:
    if risks:
        category = Category(risks[0].value)
    floors = [FLOORS[risk] for risk in risks]
    if category == Category.UNKNOWN:
        floors.append(Severity.SEV3)
    return category, min((severity, *floors), key=SEVERITY_RANK.__getitem__)
