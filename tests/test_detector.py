
import unittest

from detector.scam_detector import analyze_message


class TestScamDetector(unittest.TestCase):

    def test_normal_message(self):
        message = "Your backup completed successfully."
        result = analyze_message(message)

        self.assertEqual(result["score"], 0)
        self.assertEqual(
            result["classification"],
            "Not flagged"
        )

    def test_urgent_warning(self):
        message = (
            "Your computer is infected! "
            "Contact support immediately to prevent damage."
        )

        result = analyze_message(message)

        self.assertEqual(result["score"], 45)
        self.assertEqual(
            result["classification"],
            "Suspicious"
        )

    def test_remote_access_warning(self):
        message = (
            "Critical virus detected. Official support "
            "requires remote access immediately."
        )

        result = analyze_message(message)

        self.assertEqual(result["score"], 95)
        self.assertIn(
            "remote_access",
            result["indicators"]
        )

    def test_maximum_score(self):
        message = (
            "Critical virus detected. Official support "
            "requires remote access immediately. "
            "Payment required."
        )

        result = analyze_message(message)

        self.assertEqual(result["score"], 100)

    def test_case_insensitive(self):
        result = analyze_message("ACT NOW")

        self.assertIn("urgency", result["indicators"])

    def test_repeated_keyword_only_counts_once(self):
        result = analyze_message(
            "Urgent! Urgent! Act now!"
        )

        self.assertEqual(result["score"], 20)

    def test_invalid_input(self):
        with self.assertRaises(TypeError):
            analyze_message(None)


if __name__ == "__main__":
    unittest.main()
