import unittest
from secure_rag import (
    Source,
    unique_document_position,
    position_checked_answer
)

URI = "s3://example/approved.txt"

A = "Review the bucket permissions."
B = "Never disable public access protection."
C = "Record the approved corrective action."
D = "Verify the final configuration."

class PositionOverlapTests(unittest.TestCase):

    def render(self, document, passages):
        sources = [
            Source(f"S{i}", "approved.txt", text)
            for i, text in enumerate(passages, 1)
        ]
        original = tuple(sources)

        origins = {
            s.id: (URI, s.excerpt)
            for s in sources
        }

        answer = position_checked_answer(
            sources, origins, {URI: document}
        )

        self.assertEqual(tuple(sources), original)
        return answer

    def test_forward(self):
        self.assertEqual(
            self.render(A+" "+B+" "+C,
                        [A+" "+B, B+" "+C]),
            "[S1] [S2] "+A+" "+B+" "+C
        )

    def test_reverse(self):
        self.assertEqual(
            self.render(A+" "+B+" "+C,
                        [B+" "+C, A+" "+B]),
            "[S1] [S2] "+A+" "+B+" "+C
        )

    def test_three_passages(self):
        self.assertEqual(
            self.render(A+" "+B+" "+C+" "+D,
                        [A+" "+B, B+" "+C, C+" "+D]),
            "[S1] [S2] [S3] "+A+" "+B+" "+C+" "+D
        )

    def test_whitespace(self):
        self.assertEqual(
            self.render(A+"\n"+B+" "+C,
                        [A+"\n"+B, B+" "+C]),
            "[S1] [S2] "+A+"\n"+B+" "+C
        )

    def test_containment(self):
        self.assertEqual(
            self.render(A+" "+B, [A+" "+B, B]),
            "[S1] [S2] "+A+" "+B
        )

    def test_no_overlap(self):
        self.assertEqual(
            self.render(A+" "+B+" "+C, [A, C]),
            "[S1] "+A+"\n\n[S2] "+C
        )

    def test_ambiguous_position(self):
        self.assertIsNone(
            unique_document_position(
                A+" "+B+" "+A, A
            )
        )

    def test_partial_word(self):
        self.assertIsNone(
            unique_document_position(
                "Unauthorized access.", "authorized"
            )
        )

    def test_context_preservation(self):
        first = "Allow the requested action."

        for prefix in [
            "Do not ",
            "Only after approval, ",
            "Exception: ",
            "Do not, e.g. ",
            "Warning. "
        ]:
            with self.subTest(prefix=prefix):
                second = prefix + first

                # Both passages exist at distinct locations.
                document = first+" "+B+" "+second

                self.assertEqual(
                    self.render(document, [first, second]),
                    "[S1] "+first+"\n\n[S2] "+second
                )

    def test_cross_document_isolation(self):
        other = "s3://example/other.txt"

        sources = [
            Source("S1", "approved.txt", A+" "+B),
            Source("S2", "other.txt", B+" "+C)
        ]

        result = position_checked_answer(
            sources,
            {
                "S1": (URI, A+" "+B),
                "S2": (other, B+" "+C)
            },
            {
                URI: A+" "+B,
                other: B+" "+C
            }
        )

        self.assertEqual(
            result,
            "[S1] "+A+" "+B+"\n\n[S2] "+B+" "+C
        )

    def test_masked_passage(self):
        sources = [
            Source("S1", "approved.txt", A+" "+B),
            Source("S2", "approved.txt", "[MASKED] "+C)
        ]

        result = position_checked_answer(
            sources,
            {
                "S1": (URI, A+" "+B),
                "S2": (URI, B+" "+C)
            },
            {URI: A+" "+B+" "+C}
        )

        self.assertEqual(
            result,
            "[S1] "+A+" "+B+"\n\n[S2] [MASKED] "+C
        )

    def test_missing_origin(self):
        sources = [Source("S1", "approved.txt", A)]

        self.assertEqual(
            position_checked_answer(sources, {}, {}),
            "[S1] "+A
        )

if __name__ == "__main__":
    unittest.main()
