"""Corpus-preservation and boundary checks for the ktime_set native adapter."""
import copy
import unittest
import linux_ktime_set_native_cases as adapter
import linux_ktime_set_v1_cases as original
import linux_ktime_set_v1_reference as reference

M = 1 << 64
H = 1 << 63
K = H - 1
S = 9223372036
ENTRY = "native_linux_ktime_set_v1"


class KtimeSetNativeAdapterControls(unittest.TestCase):
    def test_complete_original_corpus_identity_order_and_arguments(self):
        source = original.selected_cases()
        rows = adapter.selected_cases()
        self.assertEqual(len(source), 9498)
        self.assertEqual(len(rows), len(source))
        self.assertEqual(len({row["id"] for row in rows}), 9498)
        self.assertEqual(adapter.EXPORTS, (ENTRY,))
        for before, after in zip(source, rows):
            self.assertEqual(set(after), {"id", "entry", "args", "output_index"})
            self.assertEqual(after["id"], before["id"])
            self.assertEqual(after["entry"], before["export"])
            self.assertIs(type(after["args"]), tuple)
            self.assertEqual(after["args"], tuple(before["args"]))
            self.assertIsNone(after["output_index"])

    def test_literal_full_word_boundary_results(self):
        goldens = (
            (0, 0, 0), (0, M - 1, M - 1), (1, M - 1, 999999999),
            (H, 0, 0), (H, H, H), (H, M - 1, M - 1),
            (H + 1, 0, 1000000000), (M - 1, 0, M - 1000000000),
            (S - 1, 1854775808, H), (S - 1, 1854775807, K),
            (S, 0, K), (S, M - 1, K), (H - 1, M - 1, K),
        )
        for index, (seconds, nanoseconds, wanted) in enumerate(goldens):
            row = {"id": "golden-" + str(index), "entry": ENTRY,
                   "args": (seconds, nanoseconds), "output_index": None}
            value, after = adapter.expected(row)
            self.assertIs(type(value), int)
            self.assertEqual(value, wanted)
            self.assertEqual(after, [seconds, nanoseconds])

    def test_every_case_uses_independent_original_oracle(self):
        for source, row in zip(original.selected_cases(), adapter.selected_cases()):
            value, arguments = adapter.expected(row)
            self.assertIs(type(value), int)
            self.assertEqual(value, reference.expected(source))
            self.assertEqual(arguments, source["args"])
            self.assertTrue(0 <= value < M)

    def test_invalid_shapes_and_non_raw_words_are_refused(self):
        base = {"id": "sample", "entry": ENTRY, "args": [0, 0], "output_index": None}
        invalid = [None, (), [], {**base, "extra": 1},
                   {key: value for key, value in base.items() if key != "id"}]
        for key, values in (
            ("id", ("", 0, True, None)),
            ("entry", ("other", 0, True, None)),
            ("args", (None, "", [], [0], [0, 0, 0], [True, 0],
                      [0, False], [-1, 0], [M, 0], [0, M], [0.0, 0], ["0", 0])),
            ("output_index", (0, False, 1, "0")),
        ):
            invalid.extend({**base, key: value} for value in values)
        for row in invalid:
            with self.subTest(case=repr(row)):
                with self.assertRaises(ValueError):
                    adapter.expected(row)
        class IntegerSubclass(int):
            pass
        class DictSubclass(dict):
            pass
        for row in ({**base, "args": [IntegerSubclass(0), 0]}, DictSubclass(base)):
            with self.assertRaises(ValueError):
                adapter.expected(row)

    def test_no_caller_mutation_and_fresh_case_containers(self):
        for arguments in ([H, M - 1], (H, M - 1)):
            row = {"id": "immutable", "entry": ENTRY, "args": arguments, "output_index": None}
            before = copy.deepcopy(row)
            result = adapter.expected(row)
            self.assertEqual(row, before)
            result[1][0] = 0
            self.assertEqual(row, before)
        first, second = adapter.selected_cases(), adapter.selected_cases()
        self.assertIsNot(first, second)
        self.assertIsNot(first[0], second[0])
        first[0]["id"] = "changed"
        self.assertEqual(second[0]["id"], original.selected_cases()[0]["id"])


if __name__ == "__main__":
    unittest.main()
