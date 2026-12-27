"""Offline checks for the portfolio's local references and example prompts."""
import re
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]


class DocumentationTests(unittest.TestCase):
    def test_relative_paths(self):
        pages = [ROOT / name for name in (
            "README.md", "SECURITY.md", "docs/security-upgrade-progress.md",
            "screenshots/SCREENSHOT_INDEX.md", "security/README.md")]
        for page in pages:
            for url in re.findall(r"\]\(([^)]+)\)", page.read_text(encoding="utf-8")):
                ref = urlsplit(url)
                if ref.scheme or ref.netloc or not ref.path:
                    continue
                target = (page.parent / unquote(ref.path)).resolve()
                with self.subTest(page=page.name, path=ref.path):
                    self.assertTrue(target.is_relative_to(ROOT))
                    self.assertTrue(target.exists())

    def test_supported_examples_match_ui(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        app = (ROOT / "app.py").read_text(encoding="utf-8")
        examples = re.findall(r"^\| Amazon (?:EC2|S3|CloudWatch) \| ([^|]+) \|$", readme, re.M)
        self.assertEqual(len(set(examples)), 3)
        for question in examples:
            self.assertIn(question, app)
