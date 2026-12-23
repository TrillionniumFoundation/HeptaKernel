"""Pure source/model controls for the isolated clocksource_cyc2ns value leaf."""
import ast
import json
import unittest
from pathlib import Path
import author_linux_clocksource_cyc2ns_v1 as author
import linux_clocksource_cyc2ns_v1_reference as reference
import linux_clocksource_cyc2ns_v1_cases as cases
import linux_clocksource_cyc2ns_v1_text as text_ir

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = {"vectors": [], "goldens": [], "mutants": [], "model_mutants": [],
            "refusals": [], "facts": {}}
INTERPRETER_EDITS = json.loads(r'''[
  {
    "old": "\"\"\"Small bounded text interpreter for this scalar-only source, not a compiler.\n\nNo eval/exec, project author import, subprocess, ctypes, object loader or decoder.\nThe accepted operations are explicit unsigned scalar IR operations only.\n\"\"\"",
    "new": "\"\"\"Bounded text interpreter for the clocksource_cyc2ns source, not a compiler.\n\nNo eval/exec, project author import, subprocess, ctypes, object loader or decoder.\nOnly explicit unsigned IR and the single admitted mutable byte view are modeled.\n\"\"\"",
    "count": 1
  },
  {
    "old": "ENTRIES = ((\"native_linux_clocksource_delta_v1\", \"u64\"),)\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"steps\": 0}",
    "new": "ENTRIES = ((\"native_linux_clocksource_cyc2ns_v1\", \"u64\"),)\nCOUNTERS = {\"parses\": 0, \"calls\": 0, \"returns\": 0, \"steps\": 0, \"stores\": 0}\nSCALAR_LIMITS = {\"u64\": MASK, \"usize\": MASK, \"u8\": 255, \"bool\": 1}",
    "count": 1
  },
  {
    "old": "r\"):(u64|bool)\", field)",
    "new": "r\"):(u64|usize|u8|bool|mutbuf)\", field)",
    "count": 1
  },
  {
    "old": "\"typed scalar parameter\"",
    "new": "\"typed scalar or mutable-view parameter\"",
    "count": 1
  },
  {
    "old": "r\")\\(([^)]*)\\) -> \\((u64|bool)\\) effects\\(\\) entry\\(start\\)\", line)",
    "new": "r\")\\(([^)]*)\\) -> \\((u64|bool)\\) effects\\(write,trap\\) entry\\(start\\)\", line)",
    "count": 1
  },
  {
    "old": "require(parameters(params) == ((\"now\", \"u64\"), (\"last\", \"u64\"),\n                                           (\"mask\", \"u64\"), (\"max_delta\", \"u64\")),\n                    \"four full u64 args\")",
    "new": "require(parameters(params) == ((\"cycles\", \"u64\"), (\"raw_mult\", \"u64\"),\n                                           (\"raw_shift\", \"u64\"), (\"output\", \"mutbuf\")),\n                    \"three raw u64 words and one mutable view\")",
    "count": 1
  },
  {
    "old": "require(1 <= len(block[\"lines\"]) <= 32, \"instruction bound\")",
    "new": "require(1 <= len(block[\"lines\"]) <= 64, \"instruction bound\")",
    "count": 1
  },
  {
    "old": "r\"):(u64|bool) = ([a-z.]+)\\(([^)]*)\\)(?: (\\{.*\\}))?\", line)",
    "new": "r\"):(u64|usize|u8|bool) = ([a-z.]+)\\(([^)]*)\\)(?: (\\{.*\\}))?\", line)",
    "count": 1
  },
  {
    "old": "require(not args and value_type == \"u64\", \"u64 constant\")",
    "new": "require(not args and value_type in (\"u64\", \"usize\"), \"word constant\")",
    "count": 1
  },
  {
    "old": "require(type(value) is int and 0 <= value <= MASK, \"u64 constant range\")",
    "new": "require(type(value) is int and 0 <= value <= SCALAR_LIMITS[value_type], \"constant range\")",
    "count": 1
  },
  {
    "old": "elif operation in (\"int.sub.wrap\", \"bit.and\"):",
    "new": "elif operation in (\"int.sub.wrap\", \"int.mul.wrap\", \"int.shr.checked\", \"bit.and\"):",
    "count": 1
  },
  {
    "old": "elif operation in (\"compare.lt\", \"compare.gt\"):",
    "new": "elif operation in (\"compare.eq\", \"compare.lt\", \"compare.gt\"):",
    "count": 1
  },
  {
    "old": "require(all(scope[x] == \"u64\" for x in args), \"unsigned compare operands\")\n                        value = None\n                    else:",
    "new": "require(scope[args[0]] == scope[args[1]] and scope[args[0]] in (\"u64\", \"usize\"),\n                                \"same unsigned compare operands\")\n                        value = None\n                    elif operation == \"buffer.len\":\n                        require(annotation is None and value_type == \"usize\" and len(args) == 1\n                                and scope[args[0]] == \"mutbuf\", \"mutable view length\")\n                        value = None\n                    elif operation == \"int.cast\":\n                        require(value_type == \"u8\" and len(args) == 1 and scope[args[0]] == \"u64\",\n                                \"byte truncation\")\n                        require(json.loads(annotation or \"null\") == {\"mode\": \"wrap\"},\n                                \"explicit wrapping cast\")\n                        value = None\n                    else:",
    "count": 1
  },
  {
    "old": "                match = re.fullmatch(\n                    \"branch (\" + NAME + \") (\" + NAME",
    "new": "                match = re.fullmatch(r\"_ = buffer\\.store\\(([^)]*)\\)\", line)\n                if match:\n                    require(not last, \"store cannot terminate\")\n                    args = arguments(match.group(1))\n                    require(len(args) == 3 and all(x in scope for x in args), \"store arguments\")\n                    require(tuple(scope[x] for x in args) == (\"mutbuf\", \"usize\", \"u8\"),\n                            \"mutable byte store contract\")\n                    instructions.append((\"store\", args))\n                    continue\n                match = re.fullmatch(\n                    \"branch (\" + NAME + \") (\" + NAME",
    "count": 1
  },
  {
    "old": "def run(functions, entry, *words):\n    require(len(words) == 4, \"four raw input words\")\n    require(all(type(word) is int and 0 <= word <= MASK for word in words),\n            \"raw input u64 words\")",
    "new": "def run(functions, entry, cycles, raw_mult, raw_shift, output):\n    words = (cycles, raw_mult, raw_shift)\n    require(all(type(word) is int and 0 <= word <= MASK for word in words),\n            \"three raw input u64 words\")\n    require(type(output) in (bytearray, memoryview), \"mutable output bytes\")\n    view = memoryview(output)\n    require(view.ndim == 1 and view.format == \"B\" and view.c_contiguous and not view.readonly,\n            \"resident writable byte view\")",
    "count": 1
  },
  {
    "old": "label, supplied = \"start\", tuple(words)\n    trace = []",
    "new": "label, supplied = \"start\", (*words, view)\n    trace = []\n    writes = []",
    "count": 1
  },
  {
    "old": "require(steps <= 64, \"instruction fuel\")",
    "new": "require(steps <= 256, \"instruction fuel\")",
    "count": 1
  },
  {
    "old": "                elif operation == \"bit.and\":\n                    value = values[0] & values[1]",
    "new": "                elif operation == \"int.mul.wrap\":\n                    value = (values[0] * values[1]) & MASK\n                elif operation == \"int.shr.checked\":\n                    require(values[1] < 64, \"checked unsigned shift\")\n                    value = values[0] >> values[1]\n                elif operation == \"bit.and\":\n                    value = values[0] & values[1]\n                elif operation == \"buffer.len\":\n                    value = len(values[0])\n                elif operation == \"int.cast\":\n                    value = values[0] & 255\n                elif operation == \"compare.eq\":\n                    value = int(values[0] == values[1])",
    "count": 1
  },
  {
    "old": "require(type(value) is int and 0 <= value <= MASK, \"raw scalar result\")",
    "new": "require(type(value) is int and 0 <= value <= SCALAR_LIMITS[value_type],\n                        \"typed scalar result\")",
    "count": 1
  },
  {
    "old": "            elif instruction[0] == \"branch\":",
    "new": "            elif instruction[0] == \"store\":\n                target, offset, octet = (scope[x] for x in instruction[1])\n                require(type(offset) is int and 0 <= offset < len(target), \"checked byte store\")\n                require(type(octet) is int and 0 <= octet <= 255, \"byte value\")\n                target[offset] = octet\n                writes.append((offset, octet))\n                COUNTERS[\"stores\"] += 1\n            elif instruction[0] == \"branch\":",
    "count": 1
  },
  {
    "old": "return {\"return\": result, \"blocks\": tuple(trace), \"instructions\": steps}",
    "new": "return {\"return\": result, \"blocks\": tuple(trace), \"instructions\": steps,\n                        \"writes\": tuple(writes)}",
    "count": 1
  }
]''')
GOLDENS = (
    (0, 0, 0, 0),
    (0, 0xffffffff, 63, 0),
    (1, 1, 0, 1),
    (0xffffffffffffffff, 1, 0, 0xffffffffffffffff),
    (0xffffffffffffffff, 1, 63, 1),
    (0x8000000000000000, 2, 0, 0),
    (0xffffffffffffffff, 2, 1, 0x7fffffffffffffff),
    (0x0102030405060708, 1, 0, 0x0102030405060708),
    (0xffffffffffffffff, 0x100000001, 0, 0xffffffffffffffff),
    (0xffffffffffffffff, 1, 0x10000003f, 1),
    (0xffffffffffffffff, 1, 0x8000000000000000, 0xffffffffffffffff),
    (0x8000000000000000, 0xffffffff, 63, 1),
)

def guarded_observation(program, case, alignment=0):
    cycles, mult, shift, raw_output = reference.clone_args(case["args"])
    prefix = bytes((3 + 17 * index) & 255 for index in range(19 + alignment))
    suffix = bytes((251 - 11 * index) & 255 for index in range(23))
    allocation = bytearray(prefix + bytes(raw_output) + suffix)
    start = len(prefix)
    output = memoryview(allocation)[start:start + len(raw_output)]
    before = bytes(allocation)
    execution = text_ir.run(program, case["entry"], cycles, mult, shift, output)
    return {"id": case["id"], "origin": case.get("origin"), "input_words": [cycles, mult, shift],
            "output_length": len(output), "prefix_length": len(prefix),
            "suffix_length": len(suffix), "root_before_hex": before.hex(),
            "root_after_hex": bytes(allocation).hex(), "output_after_hex": bytes(output).hex(),
            "return_u64": execution["return"], "blocks": list(execution["blocks"]),
            "instructions": execution["instructions"], "writes": [list(item) for item in execution["writes"]]}

class ClocksourceCyc2nsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = (ROOT / author.SOURCE).read_text()
        cls.program = text_ir.parse(cls.source)
        cls.rows = cases.selected_cases()

    def compare_case(self, case, alignment=0, bucket=None):
        code, expected_args = reference.expected(case)
        observation = guarded_observation(self.program, case, alignment)
        before = bytes.fromhex(observation["root_before_hex"])
        first = observation["prefix_length"]
        last = first + observation["output_length"]
        expected_root = before[:first] + bytes(expected_args[3]) + before[last:]
        self.assertEqual(observation["return_u64"], code, case["id"])
        self.assertEqual(bytes.fromhex(observation["root_after_hex"]), expected_root, case["id"])
        self.assertEqual(observation["input_words"], list(case["args"][:3]))
        if code == 0:
            self.assertEqual(len(observation["writes"]), 8)
            self.assertEqual([item[0] for item in observation["writes"]], list(range(8)))
            self.assertEqual(observation["blocks"], ["start", "check_shift", "publish"])
        else:
            self.assertEqual(code, reference.EINVAL)
            self.assertEqual(observation["writes"], [])
            self.assertEqual(observation["root_before_hex"], observation["root_after_hex"])
        if bucket is not None:
            EVIDENCE[bucket].append(observation)
        return observation

    def test_author_complete_identity_abi_and_existing_limits(self):
        bound = author.check(ROOT)
        self.assertEqual(bound["status"], "SOURCE_BOUND")
        self.assertEqual(bound["declared_inputs"], 22)
        self.assertEqual(len(author.PINS), 13)
        self.assertEqual(bound["source_counts"], {"functions": 1, "blocks": 4, "instructions": 56})
        self.assertEqual(bound["exports"], list(reference.EXPORTS))
        self.assertEqual(self.source.encode(), author.render())
        abi = json.loads((ROOT / author.ABI).read_bytes())
        record = abi["exports"][0]
        self.assertEqual(record["parameter_codes"], [1, 1, 1, 7])
        self.assertEqual(record["scalar_register_words"], 5)
        self.assertEqual((record["result_code"], record["effect_mask"], record["metadata_contract"]), (1, 12, 1))
        self.assertEqual(abi["imports"], [])
        self.assertEqual(abi["output"]["bytes"], 8)
        self.assertFalse(abi["default_runtime_integrated"])
        EVIDENCE["facts"]["source_binding"] = bound

    def test_complete_linux_definition_typedef_and_refusal(self):
        inputs = author.read_pins(ROOT)
        self.assertEqual(author.linux_definition(inputs), author.EXPECTED_DEFINITION)
        changed = (
            (b"u32 mult", b"u64 mult"),
            (b"u32 shift", b"u64 shift"),
            (b"((u64) cycles * mult) >> shift", b"((u64) cycles >> shift) * mult"),
            (b"static inline s64", b"static inline u64"),
        )
        for old, new in changed:
            altered = dict(inputs)
            definition = author.EXPECTED_DEFINITION.encode()
            self.assertEqual(definition.count(old), 1)
            self.assertEqual(altered[author.HEADER].count(definition), 1)
            altered[author.HEADER] = altered[author.HEADER].replace(definition, definition.replace(old, new, 1), 1)
            with self.assertRaises(ValueError):
                author.linux_definition(altered)
        types_path = "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h"
        altered = dict(inputs)
        altered[types_path] = altered[types_path].replace(b"typedef __u32 u32;", b"typedef __u64 u32;")
        with self.assertRaises(ValueError):
            author.linux_definition(altered)
        lock = json.loads((ROOT / author.LINUX_LOCK).read_bytes())
        self.assertEqual(len(lock["files"]), 8)
        self.assertEqual(lock["commit"], author.LINUX_COMMIT)
        self.assertEqual(lock["definitions"]["clocksource_cyc2ns"]["text"], author.EXPECTED_DEFINITION)
        EVIDENCE["facts"]["linux_file_count"] = len(lock["files"])

    def test_interpreter_complete_parent_inverse(self):
        parent = (ROOT / author.TEXT_PARENT).read_text()
        candidate = (ROOT / "tests/linux_clocksource_cyc2ns_v1_text.py").read_text()
        reconstructed = parent
        for edit in INTERPRETER_EDITS:
            self.assertEqual(reconstructed.count(edit["old"]), edit["count"])
            reconstructed = reconstructed.replace(edit["old"], edit["new"])
        self.assertEqual(reconstructed, candidate)
        restored = candidate
        for edit in reversed(INTERPRETER_EDITS):
            self.assertEqual(restored.count(edit["new"]), edit["count"])
            restored = restored.replace(edit["new"], edit["old"])
        self.assertEqual(restored, parent)
        self.assertEqual(author.identity(parent.encode())["git_blob"], "898281b8e0fa1b658c305a270a4d57895ebd4b12")
        EVIDENCE["facts"]["text_inverse"] = {"edits": len(INTERPRETER_EDITS),
                                             "whole_parent": author.identity(parent.encode()),
                                             "whole_candidate": author.identity(candidate.encode()),
                                             "complete_inverse_equal": True}

    def test_literal_full_width_goldens_and_signed_data(self):
        for index, (cycles, mult, shift, raw) in enumerate(GOLDENS):
            case = cases.row("literal-%02d" % index, cycles, mult, shift, origin="literal-full-u64-fact")
            result, after = reference.expected(case)
            self.assertEqual(result, 0)
            self.assertEqual(int.from_bytes(after[3], "little"), raw)
            self.compare_case(case, index % 8, "goldens")
        self.assertEqual(reference.signed_result(0xffffffffffffffff), -1)
        self.assertEqual(reference.signed_result(0x8000000000000000), -(1 << 63))

    def test_complete_input_corpus_all_roots_and_canaries(self):
        self.assertEqual(len(self.rows), 4964)
        self.assertEqual(len({row["id"] for row in self.rows}), 4964)
        for index, case in enumerate(self.rows):
            self.compare_case(case, index % 8, "vectors")
        EVIDENCE["facts"]["corpus_vectors"] = len(self.rows)
        EVIDENCE["facts"]["all_raw_words_preserved_by_exact_python_integer_json"] = True

    def test_every_shift_and_high32_alias_contract(self):
        full_shift_rows = [row for row in self.rows if row["origin"] == "edge-cycles-mults-every-admitted-shift"]
        self.assertEqual(len(full_shift_rows), 3072)
        self.assertEqual({row["args"][2] for row in full_shift_rows}, set(range(64)))
        aliases = [row for row in self.rows if row["origin"] == "u32-parameter-high32-alias"]
        self.assertEqual(len(aliases), 1200)
        for row in aliases:
            cycles, mult, shift, output = reference.clone_args(row["args"])
            canonical = {**row, "args": (cycles, mult % (1 << 32), shift % (1 << 32), output)}
            raw_code, raw_after = reference.expected(row)
            canonical_code, canonical_after = reference.expected(canonical)
            self.assertEqual(raw_code, canonical_code)
            self.assertEqual(raw_after[3], canonical_after[3])
            self.assertEqual(raw_after[:3], tuple(row["args"][:3]))
            self.assertEqual(canonical_after[:3], tuple(canonical["args"][:3]))
        EVIDENCE["facts"]["u32_alias_vectors"] = len(aliases)

    def test_shapes_and_no_write_failure_boundary(self):
        shapes = [row for row in self.rows if row["origin"] == "complete-shape-and-admission-order"]
        self.assertEqual(len(shapes), 180)
        self.assertEqual({len(row["args"][3]) for row in shapes}, set(cases.LENGTHS))
        for row in shapes:
            code, output = reference.expected(row)
            if len(row["args"][3]) != 8 or row["args"][2] % (1 << 32) >= 64:
                self.assertEqual(code, reference.EINVAL)
                self.assertEqual(output, reference.clone_args(row["args"]))
        blocks = self.program[reference.EXPORTS[0]]["blocks"]
        for name in ("start", "check_shift", "invalid"):
            self.assertFalse(any(item[0] == "store" for item in blocks[name]["instructions"]))
        self.assertEqual(sum(item[0] == "store" for item in blocks["publish"]["instructions"]), 8)

    def test_shape_precedes_bad_shift_and_checked_shift_is_bounded(self):
        for length in (0, 1, 7, 9):
            row = cases.row("shape-first-%d" % length, 1, 1, 64, length=length,
                            origin="literal-admission-precedence")
            observed = self.compare_case(row)
            self.assertEqual(observed["blocks"], ["start", "invalid"])
        for raw_shift in (64, 65, 0xffffffff, 0xffffffffffffffff, (1 << 32) + 64):
            row = cases.row("bad-shift-%d" % raw_shift, 1, 1, raw_shift,
                            origin="literal-shift-refusal")
            observed = self.compare_case(row)
            self.assertEqual(observed["blocks"], ["start", "check_shift", "invalid"])
        EVIDENCE["facts"]["shape_before_shift_refusal"] = True

    def test_small_domain_exhaustive_wide_model(self):
        count = 0
        for cycles in range(32):
            for mult in range(16):
                for shift in range(8):
                    row = cases.row("small-%d-%d-%d" % (cycles, mult, shift), cycles, mult, shift,
                                    origin="independent-small-integer-domain")
                    code, after = reference.expected(row)
                    self.assertEqual(code, 0)
                    quotient, _ = divmod(cycles * mult, 1 << shift)
                    self.assertEqual(int.from_bytes(after[3], "little"), quotient)
                    count += 1
        self.assertEqual(count, 4096)
        EVIDENCE["facts"]["small_model_vectors"] = count

    def test_actual_source_semantic_mutants_are_observed(self):
        mutants = [
            ("wrong-u32-mask", [('{"value":4294967295}', '{"value":4294967294}')], (1, 1, 0, 8)),
            ("multiply-becomes-subtract", [("int.mul.wrap(publish_cycles,publish_mult)",
                                           "int.sub.wrap(publish_cycles,publish_mult)")], (10, 3, 0, 8)),
            ("raw-mult-not-canonical", [("bit.and(check_mult,u32_mask)", "bit.and(check_mult,check_mult)")],
             (1, (1 << 32) + 1, 0, 8)),
            ("raw-shift-not-canonical", [("bit.and(check_shift_value,u32_mask)",
                                        "bit.and(check_shift_value,check_shift_value)")],
             (8, 1, (1 << 32) + 1, 8)),
            ("shift-before-multiply", [
                ("product:u64 = int.mul.wrap(publish_cycles,publish_mult)",
                 "product:u64 = int.shr.checked(publish_cycles,publish_shift)"),
                ("result:u64 = int.shr.checked(product,publish_shift)",
                 "result:u64 = int.mul.wrap(product,publish_mult)")], (3, 3, 1, 8)),
            ("shift-63-rejected", [('word_bits:u64 = const() {"value":64}',
                                   'word_bits:u64 = const() {"value":63}')], (0xffffffffffffffff, 1, 63, 8)),
            ("wrong-output-extent", [('output_extent:usize = const() {"value":8}',
                                     'output_extent:usize = const() {"value":9}')], (1, 1, 0, 8)),
            ("wrong-low-byte-shift", [('byte_shift_0:u64 = const() {"value":0}',
                                      'byte_shift_0:u64 = const() {"value":8}')], (0x0102030405060708, 1, 0, 8)),
            ("wrong-error", [('{"value":18446744073709551594}', '{"value":18446744073709551521}')],
             (1, 1, 0, 7)),
            ("store-before-admission", [
                ("  output_length:usize = buffer.len(output)",
                 '  early_address:usize = const() {"value":0}\n'
                 '  early_word:u64 = const() {"value":0}\n'
                 '  early_byte:u8 = int.cast(early_word) {"mode":"wrap"}\n'
                 "  _ = buffer.store(output,early_address,early_byte)\n"
                 "  output_length:usize = buffer.len(output)")], (1, 1, 0, 7)),
        ]
        for name, changes, words in mutants:
            mutated = self.source
            for old, new in changes:
                self.assertEqual(mutated.count(old), 1, name)
                mutated = mutated.replace(old, new, 1)
            program = text_ir.parse(mutated)
            cycles, mult, shift, length = words
            row = cases.row(name, cycles, mult, shift, length=length, origin="actual-mutated-HIA-text")
            expected_code, expected_args = reference.expected(row)
            observed = guarded_observation(program, row, 7)
            differs = observed["return_u64"] != expected_code or observed["output_after_hex"] != bytes(expected_args[3]).hex()
            self.assertTrue(differs, name)
            EVIDENCE["mutants"].append({"name": name, "source": author.identity(mutated.encode()),
                                       "changes": changes, "expected_return": expected_code,
                                       "expected_output_hex": bytes(expected_args[3]).hex(), "observed": observed})
        self.assertEqual(len(EVIDENCE["mutants"]), 10)

    def test_independent_wrong_algorithm_witnesses(self):
        modulus = 1 << 64
        specimens = (
            ("wide-product-shift-without-prior-wrap", 0xffffffffffffffff, 2, 1),
            ("arithmetic-shift-of-signed-product", 1 << 63, 1, 1),
            ("signed-u32-multiplier", 1, 1 << 31, 0),
        )
        for name, cycles, mult, shift in specimens:
            row = cases.row(name, cycles, mult, shift, origin="independent-algorithm-counterexample")
            code, result = reference.expected(row)
            correct = int.from_bytes(result[3], "little")
            if name.startswith("wide"):
                wrong = ((cycles * mult) >> shift) % modulus
            elif name.startswith("arithmetic"):
                wrapped = (cycles * mult) % modulus
                signed = wrapped if wrapped < (1 << 63) else wrapped - modulus
                wrong = (signed >> shift) % modulus
            else:
                signed_mult = mult - (1 << 32)
                wrong = ((cycles * signed_mult) % modulus) >> shift
            self.assertEqual(code, 0)
            self.assertNotEqual(correct, wrong)
            self.compare_case(row)
            EVIDENCE["model_mutants"].append({"name": name, "input": [cycles, mult, shift],
                                              "correct_raw": correct, "wrong_raw": wrong})

    def test_parser_rejects_unadmitted_grammar_and_effects(self):
        changes = (
            ("program.disjoint.v1", "program.views.v1"),
            ("effects(write,trap)", "effects(read,write,trap)"),
            ("cycles:u64,raw_mult:u64", "cycles:u64,raw_mult:u32"),
            ("shape_valid:bool = compare.eq", "shape_valid:u64 = compare.eq"),
            ("_ = buffer.store(publish_output,address_0,octet_0)",
             "_ = buffer.store(publish_output,octet_0,address_0)"),
            ("int.mul.wrap(publish_cycles,publish_mult)", 'call(publish_cycles,publish_mult) {"function":"external"}'),
            ("end\n", "\nend\n"),
        )
        for old, new in changes:
            source = self.source.replace(old, new, 1)
            with self.assertRaises(ValueError):
                text_ir.parse(source)
            EVIDENCE["refusals"].append({"old": old, "new": new, "stage": "text_parser"})

    def test_raw_words_and_output_objects_outside_interface_refused(self):
        row = cases.row("raw-shape", 1, 1, 0, origin="Python-model-interface")
        for index in range(3):
            for value in (-1, 1 << 64, True):
                args = list(row["args"])
                args[index] = value
                with self.assertRaises(ValueError):
                    reference.expected({**row, "args": tuple(args)})
                with self.assertRaises(ValueError):
                    text_ir.run(self.program, row["entry"], *args)
        with self.assertRaises(ValueError):
            text_ir.run(self.program, row["entry"], 1, 1, 0, bytes(8))
        EVIDENCE["facts"]["python_interface_refusals_are_not_native_errno_cases"] = True

    def test_model_and_interpreter_import_boundaries(self):
        files = {
            "tests/linux_clocksource_cyc2ns_v1_reference.py": set(),
            "tests/linux_clocksource_cyc2ns_v1_cases.py": set(),
            "tests/linux_clocksource_cyc2ns_v1_text.py": {"json", "re"},
        }
        observed = {}
        for name, allowed in files.items():
            tree = ast.parse((ROOT / name).read_bytes(), filename=name)
            imports = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    imports.update(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom):
                    imports.add(node.module)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                    self.assertNotIn(node.func.id, {"eval", "exec", "compile", "__import__"})
            self.assertEqual(imports, allowed, name)
            observed[name] = sorted(imports)
        EVIDENCE["facts"]["independent_imports"] = observed

if __name__ == "__main__":
    unittest.main()
