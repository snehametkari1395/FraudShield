"""Questions for measuring the assistant's playbook search.

PRACTICE questions may be used while improving the search. TEST questions were
written before any change and must not be used for tuning: they are only run
to report the final score.
"""

PRACTICE_QUESTIONS = [
    ("A nurse typed her password into a fake login page", "Credential compromise"),
    ("Someone's account was hacked, what now?", "Credential compromise"),
    ("A supplier emailed new bank details for the next invoice", "Payment fraud"),
    ("We already paid an invoice to a scammer's IBAN", "Payment fraud"),
    ("Several staff got the same suspicious email with a link", "Phishing response"),
    ("How do we respond to a phishing campaign?", "Phishing response"),
    ("The CEO asked accounts for an urgent transfer by email", "Payment fraud"),
    ("MFA prompts keep appearing on a doctor's phone", "Credential compromise"),
]

TEST_QUESTIONS = [
    ("Radiology received a fake DHL message, what should we do?", "Phishing response"),
    ("An email pretending to be Microsoft asks staff to verify their mailbox", "Phishing response"),
    ("Which steps apply when many people report the same scam mail?", "Phishing response"),
    ("Should we block the sender domain of a malicious email?", "Phishing response"),
    ("A doctor gave away her login details on a fake website", "Credential compromise"),
    ("Strange sign-ins from another country on a staff account", "Credential compromise"),
    ("Someone shared their username and password over the phone", "Credential compromise"),
    ("A user's session may have been stolen", "Credential compromise"),
    ("Finance received a request to change the supplier's account number", "Payment fraud"),
    ("We transferred money after a fake invoice", "Payment fraud"),
    ("The director wants a wire transfer done secretly today", "Payment fraud"),
    ("An invoice arrived with a different IBAN than usual", "Payment fraud"),
]
