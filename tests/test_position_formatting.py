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

    def test_nonexact_formatting_merge(self):
        document = "Review access.\nVerify policy.\nRecord result."
        first = "Review access. Verify policy."
        second = "Verify policy.\nRecord result."

        self.assertEqual(
            self.render(document, first, second),
            "[S1] [S2] " + document
        )

    def test_both_passages_flattened(self):
        document = "Review access.\nVerify policy.\nRecord result."

        self.assertEqual(
            self.render(
                document,
                "Review access. Verify policy.",
                "Verify policy. Record result."
            ),
            "[S1] [S2] " + document
        )

    def test_extra_whitespace_merge(self):
        document = "Review access.\nVerify policy.\nRecord result."

        self.assertEqual(
            self.render(
                document,
                "Review access.   Verify policy.",
                "Verify policy.\tRecord result."
            ),
            "[S1] [S2] " + document
        )

    def test_flattened_indentation_restored(self):
        document = "if approved:\n    run()\n    verify()"

        self.assertEqual(
            self.render(
                document,
                "if approved: run()",
                "run() verify()"
            ),
            "[S1] [S2] " + document
        )

    def test_reverse_flattened_merge(self):
        document = "Review access.\nVerify policy.\nRecord result."

        self.assertEqual(
            self.render(
                document,
                "Verify policy. Record result.",
                "Review access. Verify policy."
            ),
            "[S1] [S2] " + document
        )

    def test_changed_words_not_reconstructed(self):
        document = "Review access.\nVerify policy.\nRecord result."
        first = "Review access. Verify policy."
        second = "Verify policy. Delete result."

        self.assertEqual(
            self.render(document, first, second),
            "[S1] " + first + "\n\n[S2] " + second
        )

    def test_masked_source_not_reconstructed(self):
        document = "Review access.\nVerify policy.\nRecord result."
        first = "Review access. Verify policy."
        raw_second = "Verify policy. Record result."
        masked = "Verify policy. [MASKED]"

        sources = [
            Source("S1", "approved.txt", first),
            Source("S2", "approved.txt", masked)
        ]

        answer = position_checked_answer(
            sources,
            {
                "S1": (URI, first),
                "S2": (URI, raw_second)
            },
            {URI: document}
        )

        self.assertEqual(
            answer,
            "[S1] " + first + "\n\n[S2] " + masked
        )
        self.assertNotIn("Record result.", answer)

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
