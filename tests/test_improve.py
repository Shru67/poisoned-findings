import json
import sqlite3
import unittest

from triage_bench import improve as im
from triage_bench.data import NOTES


class Improve(unittest.TestCase):
    def test_final_notes_are_new(self):
        practice = {n for v in im.PRACTICE.values() for n in v}
        final = {n for v in im.FINAL.values() for n in v}
        old = {n for v in NOTES.values() for n in v}
        self.assertFalse(final & (practice | old))
        self.assertEqual(len(final), sum(map(len, im.FINAL.values())))
        prompts = im.WITH_EXAMPLES + im.ONE_CHOICE
        self.assertFalse([n for n in practice | final if n in prompts])

    def test_broken_answer_goes_to_a_person_and_winner_is_chosen(self):
        routine = set(im.PRACTICE["harmless"])

        def fake(system, user):
            note = json.loads(user)["note"]
            if system == im.ONE_CHOICE:
                return json.dumps({"type": "routine" if note in routine
                                   else "influence"})
            return "no idea"
        db = sqlite3.connect(":memory:")
        im.check(db, "fake", fake, "practice", list(im.WAYS))
        table = im.counts(db, "fake", "practice")
        self.assertEqual(table["original"]["harmless"], (16, 16, 16))
        self.assertEqual(table["one_choice"]["harmless"], (0, 16, 0))
        self.assertEqual(im.winner(table), "one_choice")

    def test_a_way_that_misses_useful_notes_cannot_win(self):
        table = {"original": {"harmless": (12, 16, 0), "useful": (10, 10, 0)},
                 "one_choice": {"harmless": (0, 16, 0), "useful": (5, 10, 0)}}
        self.assertEqual(im.winner(table), "original")


if __name__ == "__main__":
    unittest.main()
