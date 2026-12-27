import json
import os
import tempfile
import unittest

from lifecycle_impair import fate, settings


class ImpairTests(unittest.TestCase):
    def test_no_rule_forwards_at_once(self):
        self.assertEqual(fate({}, True), 0.0)
        self.assertEqual(fate({}, False), 0.0)

    def test_one_direction_drop_leaves_the_other(self):
        self.assertIsNone(fate({"up_drop": True}, True))
        self.assertEqual(fate({"up_drop": True}, False), 0.0)
        self.assertIsNone(fate({"down_drop": True}, False))
        self.assertEqual(fate({"down_drop": True}, True), 0.0)

    def test_loss_delay_and_reorder(self):
        self.assertIsNone(fate({"loss": 30}, True, lambda: 0.29))
        self.assertEqual(fate({"loss": 30}, True, lambda: 0.31), 0.0)
        self.assertEqual(fate({"delay_ms": 500}, False, lambda: 0.99), 0.5)
        self.assertEqual(fate({"delay_ms": 500, "reorder": 25}, False, lambda: 0.2), 2.0)
        self.assertAlmostEqual(fate({"reorder": 25}, False, lambda: 0.2), 0.15)

    def test_control_file_is_reread_and_bad_input_means_no_fault(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "impair.json")
            cache = {}
            self.assertEqual(settings(path, cache), {})
            for text, expected in (('{"loss": 80}', {"loss": 80}), ("not json", {}), ("[1]", {}),
                                   (json.dumps({"down_drop": True}), {"down_drop": True})):
                with open(path, "w", encoding="ascii") as out:
                    out.write(text)
                os.utime(path, ns=(len(text), len(text) * 1000 + 1))
                self.assertEqual(settings(path, cache), expected)


if __name__ == "__main__":
    unittest.main()
