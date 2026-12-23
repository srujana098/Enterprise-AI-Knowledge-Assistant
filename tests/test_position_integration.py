import json
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import secure_rag as rag

URI = "s3://example/approved.txt"

A = "Review the bucket permissions."
B = "Never disable public access protection."
C = "Record the approved corrective action."

FIRST = A + " " + B
SECOND = B + " " + C
DOCUMENT = A + " " + B + " " + C

class PositionIntegrationTests(unittest.TestCase):

    def run_turn(self, block_final=False,
                 mask_second=False):

        settings = SimpleNamespace(
            kb_id="TESTKB1234",
            threshold=0.5
        )

        retrieval = SimpleNamespace(
            retrieve=lambda **kwargs: {}
        )

        events = []
        checks = []

        def guard(runtime, settings, text,
                  source, blocked, masked, emit):

            checks.append((source, text, blocked))

            if mask_second and text == SECOND:
                return "[MASKED] " + C

            if (
                block_final
                and text.startswith("Relevant advice")
            ):
                raise rag.SecurityStop("answer_blocked")

            return text

        with (
            patch.object(
                rag, "read_approved_documents",
                return_value={URI: DOCUMENT}
            ),
            patch.object(
                rag, "verified_passages",
                return_value=[
                    (URI, FIRST),
                    (URI, SECOND)
                ]
            ),
            patch.object(
                rag, "model_answer",
                return_value=json.dumps(["S1", "S2"])
            ),
            patch.object(
                rag, "guard_text",
                side_effect=guard
            )
        ):
            turn = rag.process(
                "How do I fix S3 Access Denied?",
                settings,
                object(),
                retrieval,
                object(),
                events.append
            )

        return turn, events, checks

    def test_answer_overlap_removed(self):
        turn, events, checks = self.run_turn()

        self.assertEqual(turn.status, "answered")
        self.assertEqual(turn.answer.count(B), 1)
        self.assertIn("[S1] [S2]", turn.answer)
        self.assertIn(DOCUMENT, turn.answer)

    def test_full_citation_evidence_preserved(self):
        turn, events, checks = self.run_turn()

        self.assertEqual(
            turn.sources,
            (
                rag.Source("S1", "approved.txt", FIRST),
                rag.Source("S2", "approved.txt", SECOND)
            )
        )

    def test_final_answer_security_check(self):
        turn, events, checks = self.run_turn()

        self.assertIn(
            ("OUTPUT", turn.answer, "answer_blocked"),
            checks
        )

    def test_final_answer_blocked(self):
        turn, events, checks = self.run_turn(
            block_final=True
        )

        self.assertEqual(turn.status, "answer_blocked")
        self.assertEqual(turn.sources, ())
        self.assertNotIn(DOCUMENT, turn.answer)
        self.assertNotIn("answered", events)

    def test_masked_citation_preserved(self):
        turn, events, checks = self.run_turn(
            mask_second=True
        )

        self.assertEqual(turn.status, "answered")
        self.assertIn("[MASKED] " + C, turn.answer)
        self.assertEqual(
            turn.sources[1].excerpt,
            "[MASKED] " + C
        )

if __name__ == "__main__":
    unittest.main()
