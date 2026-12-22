"""Screenshot and QR checks: local QR decoding, safe image handling, and the vision call (faked)."""

import io
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import zxingcpp
from PIL import Image

from app.services import screenshot_check as sc
from tests.memory_db import use_memory_database


def qr_png(text: str) -> bytes:
    barcode = zxingcpp.create_barcode(text, zxingcpp.BarcodeFormat.QRCode)
    image = Image.fromarray(__import__("numpy").array(barcode.to_image(scale=6)))
    canvas = Image.new("L", (image.width + 80, image.height + 80), 255)  # quiet zone around the code
    canvas.paste(image, (40, 40))
    buffer = io.BytesIO()
    canvas.save(buffer, format="PNG")
    return buffer.getvalue()


class ScreenshotCheckTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_qr_code_is_read_locally(self):
        png, mime = sc.prepare_image(qr_png("https://parking-pay.example/pay"))
        self.assertEqual(mime, "image/png")
        self.assertEqual(sc.read_qr_codes(png), ["https://parking-pay.example/pay"])

    def test_non_images_and_huge_files_are_refused(self):
        with self.assertRaises(ValueError):
            sc.prepare_image(b"%PDF-1.7 not a picture")
        with self.assertRaises(ValueError):
            sc.prepare_image(b"0" * (sc.MAX_UPLOAD_BYTES + 1))

    def test_large_images_are_shrunk_and_metadata_dropped(self):
        buffer = io.BytesIO()
        Image.new("RGB", (4000, 3000), "white").save(buffer, format="JPEG")
        png, _ = sc.prepare_image(buffer.getvalue())
        image = Image.open(io.BytesIO(png))
        self.assertLessEqual(max(image.size), sc.MAX_SIDE)
        self.assertFalse(image.info.get("exif"))

    def test_message_combines_text_and_qr_links(self):
        read = sc.ScreenshotText(text="Your parcel is held. Pay 1.99 EUR.", sender="+44 7700 900123", channel="SMS")
        message = sc.message_from_screenshot(read, ["https://parcel-fee.example"])
        self.assertEqual(message["report_type"], "SMS")
        self.assertIn("https://parcel-fee.example", message["body"])
        self.assertEqual(message["sender"], "+44 7700 900123")
        self.assertEqual(sc.message_from_screenshot(None, [])["body"], "")

    def test_without_a_key_only_qr_codes_work(self):
        with patch("app.services.llm_structured.ANTHROPIC_API_KEY", ""), patch("app.services.llm_structured.OPENAI_API_KEY", ""):
            self.assertEqual(sc.vision_available(), "")
            with self.assertRaises(sc.NoVisionModel):
                sc.read_screenshot_text(b"png")

    def test_claude_reads_the_picture_with_fallback_and_usage_recorded(self):
        calls = {}

        class FakeMessages:
            def parse(self, **kwargs):
                calls.update(kwargs)
                return SimpleNamespace(
                    model="claude-opus-5-5", stop_reason="end_turn",
                    usage=SimpleNamespace(input_tokens=1200, output_tokens=80),
                    parsed_output=sc.ScreenshotText(text="Pay now", sender="Bank", channel="WhatsApp"),
                )

        fake_client = SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages()))
        with patch("app.services.llm_structured.ANTHROPIC_API_KEY", "test-key"), patch("anthropic.Anthropic", return_value=fake_client):
            read = sc.read_screenshot_text(b"png-bytes", "ana")
        self.assertEqual(read.channel, "WhatsApp")
        self.assertEqual(calls["fallbacks"], "default")
        self.assertIn("server-side-fallback-2026-07-01", calls["betas"])
        self.assertIn("untrusted", calls["messages"][0]["content"][1]["text"])
        from app.services.usage_limits import usage_rows

        [row] = usage_rows(1)
        self.assertEqual((row["feature"], row["provider"], row["person"], row["tokens"]),
                         ("screenshot_read", "Anthropic", "ana", 1280))

    def test_a_refusal_becomes_a_plain_message(self):
        class FakeMessages:
            def parse(self, **kwargs):
                return SimpleNamespace(model="claude-opus-5-5", stop_reason="refusal",
                                       usage=SimpleNamespace(input_tokens=10, output_tokens=0), parsed_output=None)

        fake_client = SimpleNamespace(beta=SimpleNamespace(messages=FakeMessages()))
        with patch("app.services.llm_structured.ANTHROPIC_API_KEY", "test-key"), patch("anthropic.Anthropic", return_value=fake_client):
            with self.assertRaises(ValueError):
                sc.read_screenshot_text(b"png-bytes", "ana")


if __name__ == "__main__":
    unittest.main()
