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

# Added 22 Dec 2026 with four new playbooks. Written BEFORE the playbooks and their
# "when to use" words; PRACTICE_QUESTIONS_2 may be used for tuning, TEST_QUESTIONS_2 may not.
PRACTICE_QUESTIONS_2 = [
    ("A nurse opened a Word file from an unknown sender and enabled macros", "Malware or harmful attachment"),
    ("Antivirus flagged a program someone downloaded", "Malware or harmful attachment"),
    ("All files on the shared drive now end in .locked and there's a ransom note", "Ransomware"),
    ("Attackers say they encrypted our servers and want bitcoin", "Ransomware"),
    ("A doctor left her work laptop on the train", "Lost or stolen device"),
    ("A phone with access to patient email was stolen", "Lost or stolen device"),
    ("Lab results were emailed to the wrong patient", "Data sent to the wrong person"),
    ("A spreadsheet with staff salaries was shared with an outside address", "Data sent to the wrong person"),
]

TEST_QUESTIONS_2 = [
    ("Someone ran an .exe that came in a zip file", "Malware or harmful attachment"),
    ("The PC got slow and strange pop-ups appeared after opening an invoice attachment", "Malware or harmful attachment"),
    ("A fake IT caller made a nurse install remote access software", "Malware or harmful attachment"),
    ("Computers in radiology show a message demanding payment to unlock files", "Ransomware"),
    ("The patient records system was encrypted overnight", "Ransomware"),
    ("Hackers threaten to publish our data unless we pay", "Ransomware"),
    ("An unencrypted USB stick with patient data is missing", "Lost or stolen device"),
    ("A tablet from the ward was stolen", "Lost or stolen device"),
    ("I can't find my work phone since yesterday", "Lost or stolen device"),
    ("A discharge letter was faxed to the wrong practice", "Data sent to the wrong person"),
    ("We sent an email to all patients with everyone's address visible in CC", "Data sent to the wrong person"),
    ("Medical records were posted to the wrong home address", "Data sent to the wrong person"),
]
