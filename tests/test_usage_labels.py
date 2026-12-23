"""AI usage page: calls that went through OpenRouter are not shown as OpenAI."""

import unittest
from unittest import mock

from app.services import documents, usage_limits


class ProviderLabelTests(unittest.TestCase):
    def test_older_rows_with_a_vendor_prefixed_model_show_openrouter(self):
        self.assertEqual(usage_limits._shown_provider("OpenAI", "anthropic/claude-sonnet-5.5"), "OpenRouter")
        self.assertEqual(usage_limits._shown_provider("OpenAI", "gpt-6.3-astra"), "OpenAI")
        self.assertEqual(usage_limits._shown_provider("Anthropic", "claude-opus-5-5"), "Anthropic")
        self.assertEqual(usage_limits._shown_provider(None, "x"), "Unknown")

    def test_new_rows_record_the_service_that_answered(self):
        with mock.patch("app.config.OPENAI_PROVIDER_LABEL", "OpenRouter"):
            self.assertEqual(documents.provider_label("OpenAI"), "OpenRouter")
            self.assertEqual(documents.provider_label("Anthropic"), "Anthropic")


if __name__ == "__main__":
    unittest.main()
