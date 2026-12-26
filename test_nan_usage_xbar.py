import base64
import importlib
import unittest

xbar = importlib.import_module("nan_usage_xbar")

SAMPLE = {
    "packCredits": 73.0,
    "packExpiresAt": "2027-06-08T17:46:15Z",
    "cacheSavedCredits": 996.3,
    "cacheSavedSince": "2026-12-08T18:00:00Z",
    "models": [
        {
            "model": "deepseek-v4-flash",
            "displayName": "DeepSeek V4-Flash (4.1-1214 version)",
            "creditsThisMonth": 116.9,
            "tokensThisMonth": 102_400_000,
        }
    ],
}


class XbarTitleTest(unittest.TestCase):
    def test_title_shows_credits_left_and_expiry(self):
        lines = xbar.format_xbar(SAMPLE)
        self.assertTrue(lines[0].startswith("73 credits (exp. 2027-06-08)"))

    def test_title_carries_template_image_icon(self):
        line = xbar.format_xbar(SAMPLE)[0]
        prefix = "73 credits (exp. 2027-06-08) | templateImage="
        self.assertTrue(line.startswith(prefix))
        png = base64.b64decode(line[len(prefix):])
        self.assertEqual(png[:8], b"\x89PNG\r\n\x1a\n")

    def test_title_keeps_decimal_credits(self):
        lines = xbar.format_xbar({**SAMPLE, "packCredits": 72.6})
        self.assertTrue(lines[0].startswith("72.6 credits (exp. 2027-06-08)"))

    def test_title_without_expiry(self):
        lines = xbar.format_xbar({**SAMPLE, "packExpiresAt": None})
        self.assertTrue(lines[0].startswith("73 credits | templateImage="))


class XbarDropdownTest(unittest.TestCase):
    def test_dropdown_is_dashboard_link_then_summary(self):
        lines = xbar.format_xbar(SAMPLE)
        self.assertEqual(lines[1], "73 credits (exp. 2027-06-08) | href=https://cloud.nan.builders/dashboard")
        self.assertEqual(lines[2], "---")
        self.assertEqual(
            lines[3:-2],
            [
                "NaN credits",
                "  Balance: 73 credits left (expires 2027-06-08)",
                "  Cache saved: 996.3 credits since 2026-12-08",
                "  Used this period:",
                "    DeepSeek V4-Flash (4.1-1214 version): 116.9 credits · 102.4M tokens",
            ],
        )
        self.assertEqual(lines[-2], "---")
        self.assertEqual(
            lines[-1],
            "Open Dashboard | href=https://cloud.nan.builders/dashboard",
        )
        body = "\n".join(lines)
        self.assertNotIn("refresh=true", body)
        self.assertNotIn("Expires:", body)

    def test_error_is_visible_in_the_bar(self):
        lines = xbar.format_xbar_error("NaN API rejected the session (HTTP 401)")
        self.assertEqual(lines[0], "NaN: ?")
        self.assertEqual(lines[1], "NaN: ? | href=https://cloud.nan.builders/dashboard")
        self.assertEqual(lines[2], "---")
        self.assertIn("HTTP 401", lines[3])


if __name__ == "__main__":
    unittest.main()
