"""A 0-100 risk score per supplier, built from plain reasons.

Higher means riskier. Every point comes from a reason a finance clerk can
check: bank-detail changes, lookalike domains, blocked payments, unusual
amounts, and whether there is a phone number to confirm changes.
"""

from statistics import mean, pstdev

from app.models import SupplierRecord
from app.services.fraudshield import (
    extract_domain,
    extract_sender_address,
    find_lookalike_domains,
    list_security_reports,
    list_suppliers,
)
from app.services.sender_signals import link_hosts
from app.services.fraudshield_workflows import list_payment_checks

LEVELS = ((50, "High", "red"), (25, "Medium", "orange"), (0, "Low", "green"))


def _reason(text: str, points: int) -> dict:
    return {"reason": text, "points": points}


def _times(count: int) -> str:
    return "once" if count == 1 else "twice" if count == 2 else f"{count} times"


def supplier_risk(supplier: SupplierRecord, reports=None) -> dict:
    reasons: list[dict] = []
    checks = list_payment_checks(supplier.name, limit=200)
    titles = [finding["title"] for check in checks for finding in (check.findings or [])]

    # Bank details: extra IBANs on record mean the account changed before (even if genuinely).
    extra_ibans = max(0, len(supplier.known_ibans or []) - 1)
    if extra_ibans:
        reasons.append(_reason(f"Bank details changed {_times(extra_ibans)} before (confirmed genuine)", min(20, 10 * extra_ibans)))
    change_requests = titles.count("Changed bank details")
    if change_requests:
        reasons.append(_reason(f"Asked to pay a new IBAN {_times(change_requests)}", min(30, 15 * change_requests)))
    fraud = sum(1 for check in checks if check.decision == "Fraud confirmed")
    if fraud:
        reasons.append(_reason(f"Fraud confirmed {_times(fraud)} in this supplier's name", min(30, 20 * fraud)))

    # Lookalike domains: in payment requests, or in any reported message.
    lookalikes = set()
    if "Lookalike sender domain" in titles:
        lookalikes.update(
            extract_domain(extract_sender_address(check.sender)) for check in checks
            if any(f["title"] == "Lookalike sender domain" for f in check.findings or [])
        )
    known = supplier.known_domains or []
    if known:
        for report in reports if reports is not None else list_security_reports():
            hosts = [extract_domain(extract_sender_address(report.sender or "")), *link_hosts(report.raw_content or "")]
            for hit in find_lookalike_domains([h for h in hosts if h], known):
                lookalikes.add(hit["domain"])
    lookalikes.discard("")
    if lookalikes:
        names = ", ".join(sorted(lookalikes)[:2]).replace(".", "[.]")
        reasons.append(_reason(f"Lookalike domain seen ({names})", min(30, 20 * len(lookalikes))))

    # Amounts: unusual requests add risk; a steady history is a good sign.
    unusual = titles.count("Unusual amount")
    if unusual:
        reasons.append(_reason(f"Unusually high amount requested {_times(unusual)}", min(20, 10 * unusual)))
    amounts = [float(item["amount"]) for item in supplier.amount_history or []
               if isinstance(item, dict) and item.get("amount") is not None]
    if len(amounts) >= 3 and mean(amounts) > 0:
        spread = pstdev(amounts) / mean(amounts)
        if spread <= 0.15:
            reasons.append(_reason("Invoice amounts stable", 0))
        elif spread > 0.5:
            reasons.append(_reason("Invoice amounts vary a lot, so odd amounts are harder to spot", 10))
    elif not amounts:
        reasons.append(_reason("No payment history yet, so changes are harder to spot", 10))

    # A phone number lets finance confirm a change outside email.
    if not any(any(ch.isdigit() for ch in contact) and "@" not in contact for contact in supplier.known_contacts or []):
        reasons.append(_reason("No phone number on file to confirm bank changes", 10))

    score = min(100, sum(item["points"] for item in reasons))
    level, colour = next((name, colour) for floor, name, colour in LEVELS if score >= floor)
    reasons.sort(key=lambda item: item["points"], reverse=True)
    return {"supplier": supplier.name, "score": score, "level": level, "colour": colour, "reasons": reasons}


def all_supplier_risks() -> list[dict]:
    reports = list_security_reports()
    return sorted((supplier_risk(s, reports) for s in list_suppliers()), key=lambda r: r["score"], reverse=True)
