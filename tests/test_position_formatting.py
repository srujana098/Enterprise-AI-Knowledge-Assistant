import unittest
from secure_rag import Source, position_checked_answer

URI = "s3://example/approved.txt"

class FormattingTests(unittest.TestCase):

    def render(self, document, first, second):
        sources = [
            Source("S1", "approved.txt", first),
            Source("S2", "approved.txt", second)
        ]

        original = tuple(sources)

        answer = position_checked_answer(
            sources,
            {
                "S1": (URI, first),
                "S2": (URI, second)
            },
            {URI: document}
        )

        self.assertEqual(tuple(sources), original)
        return answer

    def check_overlap(self, middle):
        a = "Review the configuration."
        c = "Record the result."

        first = a + "\n" + middle
        second = middle + "\n" + c
        document = a + "\n" + middle + "\n" + c

        self.assertEqual(
            self.render(document, first, second),
            "[S1] [S2] " + document
        )

    def test_python_indentation(self):
        self.check_overlap(
            "if approved:\n    perform_action()"
        )

    def test_yaml_indentation(self):
        self.check_overlap(
            "security:\n  public_access: false"
        )

    def test_tabs(self):
        self.check_overlap(
            "Configuration:\n\tAccess: restricted"
        )

    def test_blank_lines(self):
        self.check_overlap(
            "Verify permissions.\n\nDo not bypass approval."
        )

    def test_multiple_spaces(self):
        self.check_overlap(
            "Preserve  the  original  spacing."
        )

    def test_reverse_formatted_overlap(self):
        a = "Review configuration."
        b = "if approved:\n    perform_action()"
        c = "Record result."

        document = a + "\n" + b + "\n" + c

        self.assertEqual(
            self.render(
                document,
                b + "\n" + c,
                a + "\n" + b
            ),
            "[S1] [S2] " + document
        )

    def test_nonexact_formatting_fallback(self):
        document = "Review access.\nVerify policy.\nRecord result."
        first = "Review access. Verify policy."
        second = "Verify policy.\nRecord result."

        self.assertEqual(
            self.render(document, first, second),
            "[S1] " + first + "\n\n[S2] " + second
        )

    def test_whitespace_variant_ambiguity(self):
        document = (
            "Review  access.\n"
            "Verify policy.\n"
            "Review access."
        )

        first = "Review access."
        second = "Verify policy.\nReview access."

        self.assertEqual(
            self.render(document, first, second),
            "[S1] " + first + "\n\n[S2] " + second
        )

if __name__ == "__main__":
    unittest.main()
