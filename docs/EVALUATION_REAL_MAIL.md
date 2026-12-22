# Detection on real public emails

Run 2026-12-22T15:15:26+00:00, once, with the detector unchanged (threshold 30).

- Phishing: 250 random emails from Jose Nazario's phishing corpus, file `phishing-2024.mbox` (CC-BY-4.0, https://monkey.org/~jose/phishing/).
- Normal mail: 250 random emails from the Apache SpamAssassin public corpus, `easy_ham.tar.bz2`.
- Unreadable emails skipped: 0.

| Metric | Result |
|---|---|
| Phishing caught | 131 / 250 (52%) |
| False alarms on normal mail | 33 / 250 (13%) |
| Precision | 80% |
| Average time per email | 11.7 ms |

Warning signs most often found in caught phishing: dmarc_failed (84), dkim_failed (66), spf_failed (45), scam_pattern (40), link_action (34), reply_to_mismatch (25), dangerous_attachment (21), brand_impersonation (21).

Missed phishing: 57 had no warning signs at all; signs in the others: dmarc_failed (22), dkim_failed (14), link_action (12), reply_to_mismatch (7), spf_failed (3), scam_pattern (2).

Warning signs in false alarms: link_action (28), reply_to_mismatch (18), scam_pattern (17), credential_request (9), threat (7), urgency (5).

Only counts are shown: these are real people's emails, so no text is published.
