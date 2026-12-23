#!/usr/bin/env python3
"""Independent wide-integer and actual typed-HIA controls, with full byte roots."""
import ast
import hashlib
from pathlib import Path
import unittest
import linux_clocksource_limits_v1_reference as reference
import linux_clocksource_limits_v1_cases as cases
import linux_clocksource_limits_v1_text as vm

ROOT = Path(__file__).resolve().parents[1]
SOURCE_PATH = ROOT / "src/linux_clocksource_limits_v1.hepta"
MASK, U32 = (1 << 64) - 1, (1 << 32) - 1
CORPUS_OBSERVATIONS = []
GOLDEN_OBSERVATIONS = []
MUTANT_OBSERVATIONS = []
DIVIDER_OBSERVATIONS = []
PROPERTY_OBSERVATIONS = []
PARSER_OBSERVATIONS = []
MODEL_WITNESSES = []

LITERAL_GOLDENS = (
    ("adjust", (0,), 0, None),
    ("adjust", (100,), 11, None),
    ("adjust", (4294967295,), 472446402, None),
    ("adjust", (4294967296,), 0, None),
    ("adjust", (18446744073709551615,), 472446402, None),
    ("raw_delta", (1,), 0, None),
    ("raw_delta", (7,), 4, None),
    ("raw_delta", (8,), 7, None),
    ("raw_delta", (15,), 11, None),
    ("raw_delta", (9223372036854775808,), 8070450532247928832, None),
    ("raw_delta", (18446744073709551615,), 16140901064495857661, None),
    ("max_nsecs", (1,0,0,18446744073709551615), 0, (9223372036854775807,18446744073709551615)),
    ("max_nsecs", (1,63,0,18446744073709551615), 0, (0,18446744073709551615)),
    ("max_nsecs", (100,1,11,1000), 0, (22250,1000)),
    ("max_nsecs", (0,0,1,18446744073709551615), 0, (9223372034707292160,18446744073709551615)),
    ("max_nsecs", (4294967295,0,2,18446744073709551615), 0, (9223372034707292161,18446744073709551615)),
    ("max_nsecs", (4294967295,0,4294967295,18446744073709551615), 0, (0,4294967298)),
    ("max_nsecs", (2,0,0,18446744073709551615), 0, (9223372036854775807,9223372036854775807)),
    ("max_nsecs", (4294967295,0,1,0), 18446744073709551594, None),
    ("max_nsecs", (1,64,0,0), 18446744073709551594, None),
)


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("unique actual-text mutation")
    return source.replace(old, new, 1)


def observed(program, case, alignment=0, allow_error=False):
    output_index = case["output_index"]
    scalars = tuple(case["args"][:output_index] if output_index is not None else case["args"])
    expected_return, expected_args = reference.expected(case)
    original = bytes(case["args"][output_index]) if output_index is not None else b""
    prefix = bytes((0x83 + 29*i) & 255 for i in range(32 + alignment)) if output_index is not None else b""
    suffix = bytes((0xe1 + 17*i) & 255 for i in range(32)) if output_index is not None else b""
    allocation = bytearray(prefix + original + suffix)
    before = bytes(allocation)
    args = scalars
    if output_index is not None:
        args += (memoryview(allocation)[len(prefix):len(prefix) + len(original)],)
    error, execution = None, None
    try:
        execution = vm.run(program, case["entry"], *args)
    except ValueError as caught:
        if not allow_error:
            raise
        error = str(caught)
    expected_output = bytes(expected_args[output_index]) if output_index is not None else b""
    return {"id":case["id"], "entry":case["entry"], "origin":case["origin"],
            "alignment_offset":alignment if output_index is not None else None,
            "arguments":scalars, "output_index":output_index, "output_bytes":len(original),
            "before":before.hex(), "after":bytes(allocation).hex(),
            "expected_after":(prefix + expected_output + suffix).hex(),
            "return":execution["return"] if execution is not None else None,
            "expected_return":expected_return, "error":error, "execution":execution,
            "source_arguments_unchanged":tuple(case["args"][:output_index] if output_index is not None else case["args"]) == scalars,
            "source_output_unchanged":output_index is None or bytes(case["args"][output_index]) == original,
            "guards_unchanged":bytes(allocation[:len(prefix)]) == prefix and
                (not suffix or bytes(allocation[-len(suffix):]) == suffix)}


def sample(name, entry, words, length=16):
    args = list(words)
    if entry == vm.MAX_NSECS:
        args.append(bytes((x*37+19) & 255 for x in range(length)))
    return cases.row(name, entry, args, "source-control")


class ClocksourceLimitsControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source = SOURCE_PATH.read_text("ascii")
        cls.program = vm.parse(cls.source)

    def assert_observation(self, row):
        self.assertIsNone(row["error"])
        self.assertEqual(row["return"], row["expected_return"])
        self.assertEqual(row["after"], row["expected_after"])
        self.assertTrue(row["guards_unchanged"])
        self.assertTrue(row["source_arguments_unchanged"])
        self.assertTrue(row["source_output_unchanged"])
        trace = row["execution"]
        self.assertLessEqual(trace["instructions"], vm.INSTRUCTION_FUEL[row["entry"]])
        self.assertLessEqual(trace["blocks"], vm.BLOCK_FUEL[row["entry"]])
        self.assertLessEqual(trace["active_frames_max"], 2)
        if row["output_index"] is None:
            self.assertEqual(trace["stores"], [])
        elif row["return"] == reference.EINVAL:
            self.assertEqual(row["after"], row["before"])
            self.assertEqual(trace["stores"], [])
            self.assertEqual(trace["divisions"], [])
        else:
            self.assertEqual(row["return"], 0)
            self.assertEqual([item[0] for item in trace["stores"]], list(range(16)))
        for division in trace["divisions"]:
            value, divisor = division["arguments"]
            self.assertTrue(1 <= divisor <= U32)
            self.assertEqual(division["rounds"], 64)
            self.assertEqual(division["instructions"], 904 + 3*division["subtract_steps"])
            self.assertLess(division["max_remainder"], divisor)
            self.assertLess(division["max_candidate"], 1 << 33)
            self.assertEqual(value, division["return"]*divisor + division["final_remainder"])

    def test_01_complete_original_4910_corpus_and_roots(self):
        selected = cases.selected_cases()
        self.assertEqual(len(selected), 4910)
        self.assertEqual(len({row["id"] for row in selected}), 4910)
        self.assertEqual(sum(row["entry"] == vm.ADJUST for row in selected), 33)
        self.assertEqual(sum(row["entry"] == vm.RAW_DELTA for row in selected), 209)
        self.assertEqual(sum(row["entry"] == vm.MAX_NSECS for row in selected), 4668)
        for index, case in enumerate(selected):
            with self.subTest(case=case["id"]):
                row = observed(self.program, case, index % 8)
                self.assert_observation(row)
                CORPUS_OBSERVATIONS.append(row)

    def test_02_twenty_manual_literals_with_all_mutable_offsets(self):
        fixture = (ROOT / "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt").read_text()
        module = ast.parse(fixture)
        self.assertEqual(len(module.body), 1)
        self.assertEqual(ast.literal_eval(module.body[0].value), LITERAL_GOLDENS)
        self.assertEqual(len(LITERAL_GOLDENS), 20)
        entries = {"adjust":vm.ADJUST, "raw_delta":vm.RAW_DELTA, "max_nsecs":vm.MAX_NSECS}
        for index, (operation, words, expected_return, pair) in enumerate(LITERAL_GOLDENS):
            for offset in (range(8) if pair is not None or operation == "max_nsecs" else (0,)):
                case = sample("literal-%d-%d" % (index,offset), entries[operation], words)
                row = observed(self.program, case, offset)
                self.assert_observation(row)
                self.assertEqual(row["return"], expected_return)
                if pair is not None:
                    output = bytes.fromhex(row["after"])[32+offset:48+offset]
                    self.assertEqual(output, pair[0].to_bytes(8,"little") + pair[1].to_bytes(8,"little"))
                GOLDEN_OBSERVATIONS.append(row)
        self.assertEqual(len(GOLDEN_OBSERVATIONS), 83)

    def test_03_shape_shift_denominator_admission_order(self):
        invalids = (
            ("shape-first", (0,64,0,0), 15, ("start","invalid"), 6),
            ("shift-first", (0,64,0,0), 16, ("start","normalize","invalid"), 13),
            ("wrapped-zero", (U32,0,1,0), 16, ("start","normalize","denominator","invalid"), 21),
        )
        for label, words, length, blocks, cost in invalids:
            row = observed(self.program, sample(label, vm.MAX_NSECS, words, length), 7)
            self.assert_observation(row)
            self.assertEqual(row["return"], reference.EINVAL)
            self.assertEqual(tuple(row["execution"]["block_visits"]), tuple(vm.MAX_NSECS+":"+b for b in blocks))
            self.assertEqual(row["execution"]["instructions"], cost)
            PROPERTY_OBSERVATIONS.append(row)
        zero = observed(self.program, sample("valid-zero-mask", vm.MAX_NSECS, (100,1,11,0)), 3)
        self.assert_observation(zero)
        self.assertEqual(len(zero["execution"]["divisions"]), 1)
        self.assertEqual(bytes.fromhex(zero["after"])[35:51], bytes(16))
        PROPERTY_OBSERVATIONS.append(zero)

    def test_04_normalized_u32_axes_and_untruncated_mask(self):
        base_words = [100, 1, 11, MASK]
        baseline = observed(self.program, sample("low",vm.MAX_NSECS,base_words))
        self.assert_observation(baseline)
        for axis in range(3):
            for high in (1 << 32, 1 << 63, MASK & ~U32):
                values = list(base_words)
                values[axis] |= high
                row = observed(self.program, sample("alias-%d-%d" % (axis,high),vm.MAX_NSECS,values))
                self.assert_observation(row)
                self.assertEqual(row["return"], baseline["return"])
                self.assertEqual(row["after"], baseline["after"])
                PROPERTY_OBSERVATIONS.append(row)
        for mask in (U32, 1 << 32, 1 << 63, MASK):
            row = observed(self.program,sample("mask-%d" % mask,vm.MAX_NSECS,(1,0,0,mask)))
            self.assert_observation(row)
            raw = bytes.fromhex(row["after"])[32:48]
            self.assertEqual(int.from_bytes(raw[8:],"little"),mask)
            PROPERTY_OBSERVATIONS.append(row)

    def test_05_adjustment_integer_inequalities_and_aliases(self):
        for value in (0,1,8,9,10,11,99,100,101,1000,1<<31,U32-1,U32):
            outputs=[]
            for high in (0,1<<32,1<<63,MASK & ~U32):
                row=observed(self.program,sample("adjust-property-%d-%d" % (value,high),vm.ADJUST,(high|value,)))
                self.assert_observation(row)
                result=row["return"]
                self.assertLessEqual(result*100,value*11)
                self.assertLess(value*11,(result+1)*100)
                self.assertLessEqual(result,472446402)
                outputs.append(result)
                PROPERTY_OBSERVATIONS.append(row)
            self.assertEqual(len(set(outputs)),1)

    def test_06_raw_threshold_separate_truncations_and_full_u64(self):
        for value in (0,1,7,8,15,U32,1<<63,MASK):
            row=observed(self.program,sample("threshold-property-%d" % value,vm.RAW_DELTA,(value,)))
            self.assert_observation(row)
            q,r=divmod(value,8)
            self.assertEqual(row["return"],7*q+r//2+r//4+r//8)
            self.assertTrue(0 <= (7*value)//8-row["return"] <= 2)
            self.assertLessEqual(row["return"],16140901064495857661)
            PROPERTY_OBSERVATIONS.append(row)
        self.assertGreater(reference.expected(sample("wide",vm.RAW_DELTA,(MASK,)))[0],1<<63)
        self.assertEqual(reference.expected(sample("odd",vm.RAW_DELTA,(7,)))[0],4)

    def test_07_private_divider_every_loop_state_and_bound(self):
        for value in (0,1,2,99,100,U32-1,U32,1<<63,MASK):
            for divisor in (1,2,3,7,99,100,1<<31,U32-1,U32):
                trace=vm.run(self.program,vm.DIVIDER,value,divisor,trace_divider=True)
                self.assertEqual(trace["return"],value//divisor)
                self.assertEqual(len(trace["divisions"]),1)
                division=trace["divisions"][0]
                self.assertEqual(len(division["loop_states"]),65)
                self.assertEqual([state[2] for state in division["loop_states"]],list(range(64,-1,-1)))
                for original,denom,index,quotient,remainder in division["loop_states"]:
                    self.assertEqual((original,denom),(value,divisor))
                    self.assertEqual(value >> index, quotient*divisor + remainder)
                    self.assertTrue(0 <= remainder < divisor)
                    self.assertTrue(0 <= quotient <= MASK)
                self.assertLess(division["max_candidate"],1<<33)
                self.assertEqual(division["instructions"],904+3*division["subtract_steps"])
                DIVIDER_OBSERVATIONS.append(trace)
        self.assertEqual(len(DIVIDER_OBSERVATIONS),81)

    def test_08_complete_mask_clamp_wrapping_and_shift_properties(self):
        for words in ((0,0,1,MASK),(U32,0,2,MASK),(U32,0,U32,MASK),
                      (100,1,11,1000),(1,0,0,0),(1,0,0,7),(2,0,0,MASK)):
            row=observed(self.program,sample("geometry-"+str(words),vm.MAX_NSECS,words),5)
            self.assert_observation(row)
            output=bytes.fromhex(row["after"])[37:53]
            nsecs,cycles=int.from_bytes(output[:8],"little"),int.from_bytes(output[8:],"little")
            mult,shift,maxadj,mask=words
            denominator=((mult & U32)+(maxadj & U32)) & U32
            factor=((mult & U32)-(maxadj & U32)) & U32
            self.assertEqual(cycles,min(MASK//denominator,mask))
            self.assertEqual(nsecs,((cycles*factor)&MASK) >> (shift & U32) >> 1)
            self.assertLessEqual(cycles,mask)
            self.assertLessEqual(nsecs,MASK>>1)
            PROPERTY_OBSERVATIONS.append(row)
        for shift in range(64):
            row=observed(self.program,sample("shift-"+str(shift),vm.MAX_NSECS,(1,shift,0,MASK)))
            self.assert_observation(row)
            output=bytes.fromhex(row["after"])[32:48]
            self.assertEqual(int.from_bytes(output[:8],"little"),(MASK>>shift)>>1)
            self.assertEqual(int.from_bytes(output[8:],"little"),MASK)
            PROPERTY_OBSERVATIONS.append(row)

    def test_09_every_output_shape_and_all_byte_offsets(self):
        for length in (0,1,7,8,15,16,17,31,32,64):
            for alignment in range(8):
                case=sample("shape-%d-%d" % (length,alignment),vm.MAX_NSECS,(100,1,11,MASK),length)
                row=observed(self.program,case,alignment)
                self.assert_observation(row)
                self.assertEqual(row["return"],0 if length==16 else reference.EINVAL)
                PROPERTY_OBSERVATIONS.append(row)

    def test_10_three_entries_reject_untyped_words_without_stores(self):
        bad_words=(True,False,-1,1<<64,1.0,"1",None)
        for entry in (vm.ADJUST,vm.RAW_DELTA):
            for value in bad_words:
                with self.assertRaises(ValueError):
                    reference.expected(sample("bad",entry,(value,)))
                with self.assertRaises(ValueError):
                    vm.run(self.program,entry,value)
        for index in range(4):
            for value in bad_words:
                values=[100,1,11,MASK]
                values[index]=value
                case=sample("bad-mutable",vm.MAX_NSECS,values)
                allocation=bytearray(bytes(range(16)))
                before=bytes(allocation)
                with self.assertRaises(ValueError):
                    reference.expected(case)
                with self.assertRaises(ValueError):
                    vm.run(self.program,vm.MAX_NSECS,*values,allocation)
                self.assertEqual(bytes(allocation),before)
        for output in (bytes(16),memoryview(bytes(16)),memoryview(bytearray(32))[::2],memoryview(bytearray(16)).cast("I")):
            with self.assertRaises(ValueError):
                vm.run(self.program,vm.MAX_NSECS,100,1,11,MASK,output)
        with self.assertRaises(ValueError):
            vm.run(self.program,"not-an-export",1)

    def test_11_twenty_two_actual_hia_semantic_mutants(self):
        mutations=(
            ("adjust-u32","bit.and(raw_mult,u32_mask)","bit.or(raw_mult,u32_mask)",vm.ADJUST,(1<<32,),16),
            ("adjust-factor",'factor:u64 = const() {"value":11}','factor:u64 = const() {"value":10}',vm.ADJUST,(100,),16),
            ("adjust-denominator",'denominator:u64 = const() {"value":100}','denominator:u64 = const() {"value":99}',vm.ADJUST,(1000,),16),
            ("threshold-eighth",'three:u64 = const() {"value":3}','three:u64 = const() {"value":2}',vm.RAW_DELTA,(7,),16),
            ("threshold-subtract","int.add.wrap(partial,eighth)","int.sub.wrap(partial,eighth)",vm.RAW_DELTA,(15,),16),
            ("shape-eight",'exact_length:usize = const() {"value":16}','exact_length:usize = const() {"value":8}',vm.MAX_NSECS,(100,1,11,MASK),16),
            ("mult-u32","bit.and(input_mult,u32_mask)","bit.or(input_mult,u32_mask)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("shift-u32","bit.and(input_shift,u32_mask)","bit.or(input_shift,u32_mask)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("adj-u32","bit.and(input_maxadj,u32_mask)","bit.or(input_maxadj,u32_mask)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("shift-inclusive","compare.lt(normalized_shift,shift_limit)","compare.le(normalized_shift,shift_limit)",vm.MAX_NSECS,(1,64,0,MASK),16),
            ("denominator-wrap","bit.and(raw_sum,word_mask)","bit.or(raw_sum,word_mask)",vm.MAX_NSECS,(U32,0,1,0),16),
            ("difference-wrap","bit.and(raw_difference,word_mask)","bit.or(raw_difference,word_mask)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("zero-denominator","compare.gt(divisor,zero)","compare.ge(divisor,zero)",vm.MAX_NSECS,(0,0,0,0),16),
            ("wrong-clip","compare.gt(maximum_cycles,bound_mask)","compare.lt(maximum_cycles,bound_mask)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("product-add","int.mul.wrap(result_cycles,result_mult)","int.add.wrap(result_cycles,result_mult)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("no-margin",'half_shift:u64 = const() {"value":1}','half_shift:u64 = const() {"value":0}',vm.MAX_NSECS,(100,1,11,1000),16),
            ("cycles-word","int.shr.checked(result_cycles,byte_shift_8)","int.shr.checked(result_nsecs,byte_shift_8)",vm.MAX_NSECS,(100,1,11,1000),16),
            ("divider-strict","compare.ge(remainder_candidate,bit_divisor)","compare.gt(remainder_candidate,bit_divisor)",vm.ADJUST,(100,),16),
            ("divider-index",'bit_count:u64 = const() {"value":64}','bit_count:u64 = const() {"value":63}',vm.MAX_NSECS,(1,0,0,MASK),16),
            ("divider-carry","jump loop(keep_value,keep_divisor,keep_index,keep_quotient,keep_remainder)","jump loop(keep_value,keep_value,keep_index,keep_quotient,keep_remainder)",vm.ADJUST,(100,),16),
            ("last-store",'address_15:usize = const() {"value":15}','address_15:usize = const() {"value":14}',vm.MAX_NSECS,(1,0,0,MASK),16),
            ("early-store","  output_length:usize = buffer.len(output)",
             '  early_offset:usize = const() {"value":0}\n  early_word:u64 = const() {"value":0}\n  early_byte:u8 = int.cast(early_word) {"mode":"wrap"}\n  _ = buffer.store(output,early_offset,early_byte)\n  output_length:usize = buffer.len(output)',
             vm.MAX_NSECS,(1,0,0,MASK),15),
        )
        self.assertEqual(len(mutations),22)
        for name,old,new,entry,words,length in mutations:
            mutated=replace_once(self.source,old,new)
            program=vm.parse(mutated)
            row=observed(program,sample("mutant-"+name,entry,words,length),3,allow_error=True)
            self.assertTrue(row["error"] is not None or
                (row["return"],row["after"]) != (row["expected_return"],row["expected_after"]),name)
            MUTANT_OBSERVATIONS.append({"id":name,"old":old,"new":new,
                "mutated_source_sha256":hashlib.sha256(mutated.encode()).hexdigest(),"observation":row})
        self.assertEqual(len(MUTANT_OBSERVATIONS),22)

    def test_12_twenty_two_typed_parser_refusals(self):
        export_line="exports("+",".join(vm.EXPORTS)+")"
        changes=(
            ("blank","\nfn native_linux_clocksource_max_raw_delta_v1","\n\nfn native_linux_clocksource_max_raw_delta_v1"),
            ("import",export_line+"\n",export_line+"\nimport unknown(u64) -> (u64) effects()\n"),
            ("extra-export",export_line,export_line[:-1]+",unknown)"),
            ("return-type","raw_mult:u64) -> (u64)","raw_mult:u64) -> (bool)"),
            ("scalar-parameter","fn native_linux_clocksource_max_adjustment_v1(raw_mult:u64)","fn native_linux_clocksource_max_adjustment_v1(raw_mult:u8)"),
            ("output-root","mask:u64,output:mutbuf) -> (u64)","mask:u64,output:readbuf) -> (u64)"),
            ("call-arity","call(numerator,denominator)","call(numerator)"),
            ("loop-u8","loop_index:u64,loop_quotient:u64","loop_index:u8,loop_quotient:u64"),
            ("effect","effects(write,trap) entry(start)","effects(trap) entry(start)"),
            ("boolean-constant",'factor:u64 = const() {"value":11}','factor:u64 = const() {"value":true}'),
            ("wide-constant",'factor:u64 = const() {"value":11}','factor:u64 = const() {"value":18446744073709551616}'),
            ("duplicate-key",'factor:u64 = const() {"value":11}','factor:u64 = const() {"value":1,"value":11}'),
            ("duplicate-ssa",'factor:u64 = const() {"value":11}','mult:u64 = const() {"value":11}'),
            ("unknown-target","bound(divisor,effective_mult,shift,full_mask,denom_output)","missing(divisor,effective_mult,shift,full_mask,denom_output)"),
            ("entry-backedge","jump loop(value,divisor,bit_count,initial_quotient,initial_remainder)","jump start(value,divisor)"),
            ("unknown-operation","int.mul.wrap(mult,factor)","int.div(mult,factor)"),
            ("unchecked-shift","int.shr.checked(mask,one)","int.shr(mask,one)"),
            ("cast-mode",'int.cast(shifted_0) {"mode":"wrap"}','int.cast(shifted_0) {"mode":"checked"}'),
            ("store-unbound","buffer.store(result_output,address_0,octet_0)","buffer.store(result_output,address_0,raw_mult)"),
            ("recursive-call","digit:u64 = bit.and(shifted_value,one)",'digit:u64 = call(bit_value,bit_divisor) {"function":"clocksource_limits_div_u64_u32"}'),
            ("missing-end","  ret(done_quotient)\nend\n","  ret(done_quotient)\n"),
            ("no-final-newline","  ret(done_quotient)\nend\n","  ret(done_quotient)\nend"),
        )
        for name,old,new in changes:
            mutated=replace_once(self.source,old,new)
            with self.assertRaises(ValueError,msg=name) as caught:
                vm.parse(mutated)
            PARSER_OBSERVATIONS.append({"id":name,"error":str(caught.exception),
                "mutated_source_sha256":hashlib.sha256(mutated.encode()).hexdigest()})
        self.assertEqual(len(PARSER_OBSERVATIONS),22)

    def test_13_seven_wrong_algorithm_witnesses_are_distinct(self):
        specifications=(
            ("combined-threshold",vm.RAW_DELTA,(7,),6),
            ("unwrapped-sum",vm.MAX_NSECS,(U32,0,2,MASK),MASK//(U32+2)),
            ("unwrapped-difference",vm.MAX_NSECS,(0,0,1,MASK),((MASK*(-1))&MASK)>>1),
            ("unwrapped-product",vm.MAX_NSECS,(0,0,1,MASK),(MASK*U32)>>1),
            ("halve-cycles",vm.MAX_NSECS,(100,0,11,1001),(1001//2)*89),
            ("no-safety-margin",vm.MAX_NSECS,(1,0,0,MASK),MASK),
            ("shift-before-wrapped-product",vm.MAX_NSECS,(0,1,1,MASK),((MASK>>1)*U32 & MASK)>>1),
        )
        for label,entry,words,wrong in specifications:
            case=sample(label,entry,words)
            row=observed(self.program,case)
            self.assert_observation(row)
            if entry==vm.RAW_DELTA:
                correct=row["return"]
            else:
                output=bytes.fromhex(row["after"])[32:48]
                correct=int.from_bytes(output[8:] if label=="unwrapped-sum" else output[:8],"little")
            self.assertNotEqual(correct,wrong,label)
            MODEL_WITNESSES.append({"id":label,"entry":entry,"arguments":words,
                "correct_value":correct,"wrong_value":wrong,"observation":row})
        self.assertEqual(len(MODEL_WITNESSES),7)

    def test_14_exact_transitive_costs_and_explicit_fuel_refusal(self):
        maximum=vm.run(self.program,vm.DIVIDER,MASK,1)
        minimum=vm.run(self.program,vm.DIVIDER,0,U32)
        self.assertEqual((maximum["instructions"],maximum["blocks"]),(1096,195))
        self.assertEqual((minimum["instructions"],minimum["blocks"]),(904,195))
        output=bytearray(16)
        trace=vm.run(self.program,vm.MAX_NSECS,1,0,0,MASK,output)
        self.assertEqual((trace["instructions"],trace["blocks"]),(1205,200))
        self.assertEqual(trace["active_frames_max"],2)
        self.assertEqual(trace["divisions"][0]["instructions"],1096)
        adjust=vm.run(self.program,vm.ADJUST,U32)
        self.assertEqual(adjust["instructions"],7+adjust["divisions"][0]["instructions"])
        self.assertEqual(adjust["blocks"],196)
        raw=vm.run(self.program,vm.RAW_DELTA,MASK)
        self.assertEqual((raw["instructions"],raw["blocks"]),(9,1))
        self.assertEqual(raw["active_frames_max"],1)
        with self.assertRaises(ValueError):
            vm.run(self.program,vm.MAX_NSECS,1,0,0,MASK,bytearray(16),fuel=1204)
        for fuel in (0,-1,True,1206):
            with self.assertRaises(ValueError):
                vm.run(self.program,vm.MAX_NSECS,1,0,0,MASK,bytearray(16),fuel=fuel)
        PROPERTY_OBSERVATIONS.append({"id":"exact-transitive-costs",
            "divider_maximum":maximum,"divider_minimum":minimum,"max_nsecs":trace,
            "adjustment":adjust,"raw_delta":raw,
            "fuel_refusal_scope":"Interpreter instrumentation failure, not a public negative-return preservation claim."})

    def test_15_success_has_sixteen_stores_and_complete_two_word_output(self):
        for words in ((1,0,0,MASK),(1,63,0,MASK),(U32,0,U32,MASK),(0,0,1,MASK)):
            row=observed(self.program,sample("two-words-"+str(words),vm.MAX_NSECS,words),7)
            self.assert_observation(row)
            self.assertEqual(len(row["execution"]["stores"]),16)
            self.assertEqual(row["execution"]["admission_arguments"][-1]["block"],"calculate")
            values=row["execution"]["admission_arguments"][-1]["scalars"]
            out=bytes.fromhex(row["after"])[39:55]
            self.assertEqual(int.from_bytes(out[8:],"little"),values["result_cycles"])
            self.assertEqual(values["result_shift"],words[1]&U32)
            self.assertEqual(values["result_mult"],((words[0]&U32)-(words[2]&U32))&U32)
            PROPERTY_OBSERVATIONS.append(row)

    def test_16_original_corpus_is_fresh_and_keeps_duplicate_stimuli(self):
        first=cases.selected_cases()
        second=cases.selected_cases()
        self.assertEqual(first,second)
        self.assertIsNot(first,second)
        self.assertTrue(all(a is not b for a,b in zip(first,second)))
        self.assertTrue(all(a["args"] is not b["args"] for a,b in zip(first,second)))
        before=second[0]["args"][:]
        first[0]["args"][0]=17
        self.assertEqual(second[0]["args"],before)
        signatures=[(row["entry"],tuple(row["args"])) for row in second]
        self.assertLess(len(set(signatures)),len(signatures))
        self.assertEqual(len(second),4910)
        self.assertEqual({row["origin"] for row in second},
            {"boundary-cross-product","u32-alias","separate-floor-boundary",
             "bit-boundary","adjustment-boundary","shape-cross-product","deterministic-wide"})


if __name__ == "__main__":
    unittest.main()
