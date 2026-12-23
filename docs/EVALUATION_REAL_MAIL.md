# Detection on real public emails

Run 2026-12-22T15:36:01+00:00, once, with the detector unchanged (threshold 30).

- Phishing: 250 random emails from Jose Nazario's phishing corpus, file `phishing-2024.mbox` (CC-BY-4.0, https://monkey.org/~jose/phishing/).
- Normal mail: 250 random emails from the Apache SpamAssassin public corpus, `easy_ham.tar.bz2`.
- Unreadable emails skipped: 0.

Before the improvements (same 500 emails, first run): 131 / 250 phishing caught (52%), 33 / 250 false
alarms (13%). The rules were then improved on a *different* sample (phishing-2023, easy_ham_2) and this
sample was run once more:

**Update, 23 December 2026:** after more rules, the same emails were run once more: 201 / 250 caught (80%),
18 / 250 false alarms (7%), precision 92%. See docs/EVALUATION.md §1d. The table below is the earlier run.

| Metric | Result |
|---|---|
| Phishing caught | 188 / 250 (75%) |
| False alarms on normal mail | 18 / 250 (7%) |
| Precision | 91% |
| Average time per email | 26.7 ms |

Warning signs most often found in caught phishing: link_action (136), dmarc_failed (99), scam_pattern (84), dkim_failed (75), credential_request (61), risky_link_host (58), spf_failed (46), mailbox_warning (35).

Missed phishing: 19 had no warning signs at all; signs in the others: link_action (22), dmarc_failed (7), reply_to_mismatch (5), dkim_failed (5), spf_failed (2), payment_request (1).

Warning signs in false alarms: link_action (17), scam_pattern (11), reply_to_mismatch (8), credential_request (8), threat (4), urgency (2).

Only counts are shown: these are real people's emails, so no text is published.
