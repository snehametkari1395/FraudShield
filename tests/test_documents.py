import unittest
from datetime import date, datetime, timedelta
from unittest.mock import patch

import pymupdf
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import ExtractedDocument
from app.services.calendar_export import serialize_obligations
from app.services import documents


class DocumentServiceTests(unittest.TestCase):
    def setUp(self):
        from tests.memory_db import use_memory_database

        self.session_factory = use_memory_database(self)

    @staticmethod
    def make_pdf(text: str = "Example invoice for EUR 42.00") -> bytes:
        pdf = pymupdf.open()
        page = pdf.new_page()
        page.insert_text((72, 72), text)
        content = pdf.tobytes()
        pdf.close()
        return content

    def test_prepare_document_extracts_pdf_text_and_rejects_bad_signature(self):
        prepared = documents.prepare_document("invoice.pdf", self.make_pdf())
        self.assertEqual(prepared.mime_type, "application/pdf")
        self.assertIn("Example invoice", prepared.raw_text)
        with self.assertRaisesRegex(ValueError, "signature is invalid"):
            documents.prepare_document("invoice.pdf", b"not a pdf")

    def test_saving_document_persists_obligation_and_prevents_duplicates(self):
        prepared = documents.prepare_document("invoice.pdf", self.make_pdf())
        fields = ExtractedDocument(
            document_type="Invoice",
            provider="Example Power",
            amount=42.0,
            due_date=date(2026, 12, 20),
            confidence=0.9,
            needs_review=False,
        )

        record, duplicate = documents.save_reviewed_document(
            prepared,
            fields,
            create_obligation=True,
        )
        self.assertFalse(duplicate)
        self.assertEqual(record.provider, "Example Power")
        self.assertEqual(len(documents.list_documents()), 1)
        self.assertEqual(len(documents.list_obligations()), 1)
        loaded = documents.get_document(record.id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded.content, prepared.content)

        existing, duplicate = documents.save_reviewed_document(
            prepared,
            fields,
            create_obligation=True,
        )
        self.assertTrue(duplicate)
        self.assertEqual(existing.id, record.id)
        self.assertEqual(len(documents.list_obligations()), 1)

        self.assertTrue(documents.delete_document(record.id))
        self.assertEqual(documents.list_documents(), [])
        self.assertEqual(documents.list_obligations(), [])

    def test_obligation_status_updates_are_validated_and_persisted(self):
        prepared = documents.prepare_document("invoice.pdf", self.make_pdf())
        fields = ExtractedDocument(
            document_type="Bill",
            provider="Example Power",
            due_date=date(2026, 12, 20),
        )
        _, _ = documents.save_reviewed_document(
            prepared,
            fields,
            create_obligation=True,
        )
        obligation = documents.list_obligations()[0]

        documents.update_obligation_statuses([(obligation.id, "Paid")])
        self.assertEqual(documents.list_obligations()[0].status, "Paid")
        with self.assertRaisesRegex(ValueError, "unsupported"):
            documents.update_obligation_statuses([(obligation.id, "Sent")])

    def test_calendar_export_uses_all_day_due_dates(self):
        prepared = documents.prepare_document("invoice.pdf", self.make_pdf())
        fields = ExtractedDocument(
            document_type="Bill",
            provider="Example Power",
            due_date=date(2026, 12, 20),
        )
        documents.save_reviewed_document(
            prepared,
            fields,
            create_obligation=True,
        )

        output = serialize_obligations(documents.list_obligations())
        self.assertIn("DTSTART;VALUE=DATE:20261220", output)

    def test_provider_history_detects_changed_iban_and_amount_anomaly(self):
        iban = "DE89370400440532013000"
        for index, amount in enumerate((100.0, 110.0, 90.0)):
            prepared = documents.prepare_document(
                f"bill-{index}.pdf",
                self.make_pdf(f"Historical bill {index} amount {amount}"),
            )
            fields = ExtractedDocument(
                document_type="Bill",
                provider="Example Power",
                amount=amount,
                currency="EUR",
                iban=iban,
                domain="billing.example.test",
                invoice_number=f"OLD-{index}",
                needs_review=False,
            )
            documents.save_reviewed_document(
                prepared,
                fields,
                create_obligation=False,
            )

        current = documents.prepare_document(
            "new-bill.pdf",
            self.make_pdf("Current bill amount 150"),
        )
        fields = ExtractedDocument(
            document_type="Bill",
            provider="Example Power",
            amount=150.0,
            currency="EUR",
            iban="GB82WEST12345698765432",
            domain="billing.example.test",
            invoice_number="NEW-1",
            needs_review=False,
        )
        record, duplicate = documents.save_reviewed_document(
            current,
            fields,
            create_obligation=False,
        )
        self.assertFalse(duplicate)

        assessment = documents.get_risk_assessment(record.id)
        self.assertIsNotNone(assessment)
        codes = {indicator["code"] for indicator in assessment.indicators}
        self.assertEqual(codes, {"changed_iban", "amount_anomaly"})
        self.assertEqual(assessment.level, "high")
        self.assertEqual(len(documents.list_provider_profiles()), 1)

    def test_reviewing_an_invalid_iban_creates_a_local_indicator(self):
        prepared = documents.prepare_document("bad-bank.pdf", self.make_pdf())
        fields = ExtractedDocument(
            document_type="Invoice",
            provider="New Provider",
            iban="DE00000000000000000000",
            needs_review=False,
        )
        record, _ = documents.save_reviewed_document(
            prepared,
            fields,
            create_obligation=False,
        )

        assessment = documents.get_risk_assessment(record.id)
        self.assertIn(
            "invalid_iban",
            {indicator["code"] for indicator in assessment.indicators},
        )

    def test_document_search_returns_page_citations_and_deletion_removes_chunks(self):
        pdf = pymupdf.open()
        first_page = pdf.new_page()
        first_page.insert_text((72, 72), "A notice about general account services.")
        second_page = pdf.new_page()
        second_page.insert_text(
            (72, 72), "The payment account deadline is the twentieth of the month."
        )
        content = pdf.tobytes()
        pdf.close()

        prepared = documents.prepare_document("payment-notice.pdf", content)
        record, duplicate = documents.save_reviewed_document(
            prepared,
            ExtractedDocument(document_type="Official letter", provider="Example"),
            create_obligation=False,
        )
        self.assertFalse(duplicate)

        hits = documents.search_document_chunks("payment account deadline")
        self.assertTrue(hits)
        self.assertEqual(hits[0].document_id, record.id)
        self.assertEqual(hits[0].filename, "payment-notice.pdf")
        self.assertEqual(hits[0].page_number, 2)

        self.assertTrue(documents.delete_document(record.id))
        self.assertEqual(documents.search_document_chunks("payment account deadline"), [])

    def test_action_draft_requires_human_decision_and_persists(self):
        draft = documents.create_action_draft(
            title="Clarify invoice details",
            action_type="Question",
            recipient="Example Power",
            subject="Invoice clarification",
            content="Please confirm the current payment details.",
        )
        self.assertEqual(draft.status, "Draft")
        self.assertEqual(len(documents.list_action_drafts()), 1)
        self.assertTrue(
            documents.update_action_draft_status(draft.id, "Approved")
        )
        self.assertEqual(documents.list_action_drafts()[0].status, "Approved")
        with self.assertRaisesRegex(ValueError, "Unsupported draft status"):
            documents.update_action_draft_status(draft.id, "Sent")

    def test_document_notes_tags_reminders_and_audit_persist(self):
        prepared = documents.prepare_document(
            "tagged-contract.pdf",
            self.make_pdf("Renewal notice"),
        )
        record, _ = documents.save_reviewed_document(
            prepared,
            ExtractedDocument(
                document_type="Contract",
                provider="Example",
                needs_review=False,
            ),
            create_obligation=False,
        )

        note = documents.save_document_note(
            record.id,
            ["urgent", "renewal", "urgent"],
            "Check terms before the renewal date.",
        )
        self.assertEqual(note.tags, ["renewal", "urgent"])
        self.assertEqual(
            [item.id for item in documents.list_documents(query="renewal")],
            [record.id],
        )
        reminder = documents.create_reminder(
            "Review contract",
            datetime.now() + timedelta(days=7),
            document_id=record.id,
        )
        self.assertEqual(reminder.status, "Scheduled")
        self.assertTrue(
            documents.update_reminder_status(reminder.id, "Done")
        )
        self.assertEqual(documents.list_reminders()[0].status, "Done")
        actions = {entry.action for entry in documents.list_audit_entries()}
        self.assertIn("document_saved", actions)
        self.assertIn("document_note_saved", actions)
        self.assertIn("reminder_scheduled", actions)

    def test_demo_integration_subscription_and_bank_csv_import(self):
        account = documents.set_external_account_demo(
            "Bank / account feeds",
            "Open Banking",
            "Bank feed",
        )
        self.assertTrue(account.is_demo)
        self.assertEqual(account.status, "Demo connected")

        subscription = documents.save_subscription(
            "Example Cloud",
            12.99,
            "EUR",
            "Monthly",
            date(2026, 12, 30),
        )
        self.assertEqual(subscription.provider, "Example Cloud")
        self.assertEqual(len(documents.list_subscriptions()), 1)

        csv_content = (
            b"date,description,amount\n"
            b"2026-12-20,Example Power,-42.50\n"
            b"2026-12-21,Salary,2500.00\n"
        )
        result = documents.import_bank_csv(csv_content)
        self.assertEqual(result, {"imported": 2, "skipped": 0})

    def test_duplicate_subscription_and_renewal_alert_detection(self):
        documents.save_subscription(
            "Example Cloud",
            12.99,
            "EUR",
            "Monthly",
            date.today() + timedelta(days=20),
        )
        duplicate = documents.find_duplicate_subscription("Example  Cloud")
        self.assertIsNotNone(duplicate)

        prepared = documents.prepare_document(
            "renewing-contract.pdf",
            self.make_pdf("Contract renewal notice"),
        )
        record, _ = documents.save_reviewed_document(
            prepared,
            ExtractedDocument(
                document_type="Contract",
                provider="Example Legal",
                renewal_date=date.today() + timedelta(days=30),
                notice_period="30 days",
                needs_review=False,
            ),
            create_obligation=False,
        )
        alerts = documents.get_renewal_alerts(60)
        self.assertIn(record.id, {item.id for item in alerts})

    def test_overdue_obligations_are_detected_and_refreshed(self):
        documents.create_obligation(
            "Overdue Provider",
            "Payment",
            25.0,
            "EUR",
            date.today() - timedelta(days=5),
        )
        overdue = documents.get_overdue_obligations()
        self.assertEqual(len(overdue), 1)
        changed = documents.apply_overdue_obligation_statuses()
        self.assertEqual(changed, 1)
        refreshed = documents.list_obligations()[0]
        self.assertEqual(refreshed.status, "Needs review")

    def test_notifications_budget_forecast_and_evaluation_summary(self):
        documents.create_obligation(
            "Upcoming Provider",
            "Payment",
            40.0,
            "EUR",
            date.today() + timedelta(days=5),
        )
        documents.save_subscription(
            "Example Service",
            10.0,
            "EUR",
            "Monthly",
            date.today() + timedelta(days=10),
        )
        documents.record_model_usage(
            "test-model",
            "chat",
            input_tokens=100,
            output_tokens=50,
            latency_ms=25,
            success=True,
        )

        self.assertGreaterEqual(documents.generate_notifications(), 0)
        forecast = documents.get_budget_forecast(3)
        self.assertEqual(len(forecast), 3)
        usage = documents.list_model_usage()
        self.assertEqual(usage[0].model, "test-model")
        summary = documents.get_evaluation_summary()
        self.assertGreaterEqual(summary["documents"], 0)

    def test_chat_feedback_learning_is_persisted(self):
        record = documents.record_chat_feedback(
            "test-thread",
            "demo.user",
            "needs_improvement",
            "Summarize my invoice",
            "The invoice answer was incomplete.",
            "Include the due date.",
        )
        self.assertEqual(record.rating, "needs_improvement")
        feedback = documents.list_chat_feedback()
        self.assertEqual(len(feedback), 1)
        summary = documents.get_chat_learning_summary("demo.user")
        self.assertIn("0 helpful", summary)
        self.assertIn("1 needing improvement", summary)
        self.assertIn("Summarize my invoice", summary)
        self.assertIn("Include the due date.", summary)

    def test_help_guide_matches_topics(self):
        from app.services.help_guide import answer_help_question

        topics = answer_help_question("How do I report a phishing email?")
        self.assertEqual(topics[0].title, "Report a suspicious email or link")
        self.assertEqual(
            answer_help_question("change the model provider")[0].title,
            "Choose the AI model or provider",
        )
        self.assertEqual(answer_help_question("zzzz"), [])

    def test_synthetic_benchmarks_are_reportable(self):
        from app.services.evaluation import run_synthetic_evaluation

        results = run_synthetic_evaluation()
        self.assertGreaterEqual(len(results), 6)
        for result in results:
            self.assertGreaterEqual(result.value, 0.0)

    def test_ai_evaluation_report_is_exportable(self):
        from app.services.ai_evaluation import (
            run_ai_evaluation_report,
            serialize_ai_evaluation_report,
        )

        documents_before = len(documents.list_documents())
        report = run_ai_evaluation_report()
        self.assertEqual(len(documents.list_documents()), documents_before)
        rag = report["rag_evaluation"]
        self.assertEqual(rag["retrieval_metrics"]["cases"], 5.0)
        self.assertGreaterEqual(rag["retrieval_metrics"]["hit_at_3"], 0.8)
        self.assertEqual(rag["ragas_llm_status"], "not_requested")
        self.assertIn("framework", report)
        self.assertIn("ragas_status", report)
        self.assertTrue(report["synthetic_benchmarks"])
        self.assertIn("security_evaluation", report)
        output = serialize_ai_evaluation_report(report)
        self.assertTrue(output.startswith(b"{"))

    def test_message_investigation_detects_scam_indicators(self):
        from app.services.fraud_investigation import investigate_message

        record = investigate_message(
            "URGENT: your account is suspended. Send your OTP and wire transfer "
            "now through http://example.test/verify",
            message_type="SMS",
            check_external=False,
        )
        codes = {finding["code"] for finding in record.findings}
        self.assertIn("urgency", codes)
        self.assertIn("credential_request", codes)
        self.assertIn("threat", codes)
        self.assertIn("payment_request", codes)
        self.assertEqual(record.risk_level, "high")

    def test_demo_seed_and_local_chunk_embeddings_are_created(self):
        result = documents.seed_demo_workspace()
        self.assertEqual(result["documents"], 3)
        self.assertEqual(result["obligations"], 2)
        hits = documents.search_document_chunks("synthetic invoice example power")
        self.assertTrue(hits)
        self.assertTrue(
            any("Example Power" in hit.content for hit in hits)
            or any(hit.filename.startswith("Synthetic-") for hit in hits)
        )

    def test_local_authentication_creates_and_verifies_a_user(self):
        from app.services import auth

        auth_patch = patch.object(auth, "SessionLocal", self.session_factory)
        with auth_patch:
            created = auth.create_user(
                "demo.user",
                "strong-password",
                display_name="Demo User",
            )
            self.assertEqual(created.username, "demo.user")
            self.assertIsNotNone(
                auth.authenticate_user("demo.user", "strong-password")
            )
            self.assertIsNone(
                auth.authenticate_user("demo.user", "wrong-password")
            )

    def test_chroma_vector_search_falls_back_to_saved_chunks(self):
        prepared = documents.prepare_document(
            "vector-test.pdf",
            self.make_pdf("Renewal notice for Example Telecom"),
        )
        record, _ = documents.save_reviewed_document(
            prepared,
            ExtractedDocument(
                document_type="Contract",
                provider="Example Telecom",
            ),
            create_obligation=False,
        )
        hits = documents.search_document_chunks(
            "Example Telecom renewal",
            limit=5,
        )
        self.assertTrue(hits)
        self.assertEqual(hits[0].document_id, record.id)


if __name__ == "__main__":
    unittest.main()
