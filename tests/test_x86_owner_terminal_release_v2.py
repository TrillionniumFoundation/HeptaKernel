#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source gating and native preservation controls; no guest execution credit."""
from __future__ import annotations
import argparse, json, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'),str(ROOT / 'tests')]
import build_x86_owner_terminal_release_v2 as builder
import test_x86_owner_terminal_quiet_v1 as reader
NATIVE_REPORT = None


class ReleaseModel(reader.Program):
    """Run the actual f30 CFG, with actual quiet source and an explicit lease oracle."""
    def __init__(self, body, quiet_source, hardware, lease_result):
        original = body.decode()
        builder.require(original.splitlines()[0] == builder.RELEASE.splitlines()[0], 'Release header differs')
        normalized = original.replace('fn f30(', 'fn f0(', 1).replace(
            'effects(privilege,atomic,read,write,trap)', 'effects(privilege,read,trap)', 1)
        dummy = 'fn f1() -> (u64) effects(privilege,read,trap) entry(b0)\nblock b0()\n'
        dummy += '  v0:u64 = const() {"value":0}\n  ret(v0)\nend\n'
        super().__init__(builder.HEADER + 'exports(f0)\n' + dummy + normalized)
        self.quiet = reader.Program(quiet_source.decode())
        self.hardware, self.lease_result, self.calls = hardware,lease_result,[]

    def operation(self, op, args, attrs, kind, hardware, depth):
        if op != 'call':return super().operation(op,args,attrs,kind,hardware,depth)
        builder.require(set(attrs) == {'function'}, 'Unexpected call attributes')
        if attrs['function'] == 'f29':
            builder.require(not args, 'Quiet call arity differs')
            self.calls.append(('f29',))
            return self.quiet.call('f0',[],self.hardware)
        builder.require(attrs['function'] == 'f21' and len(args) == 3, 'Unexpected integrated callee')
        self.calls.append(('f21',*args))
        return self.lease_result


class SourceControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.source,cls.proof=builder.canonical_source();cls.functions=builder.functions(cls.source)
        cls.quiet=(builder.HEADER+'exports(f0)\n').encode()+cls.functions['f28'].replace(b'fn f28(',b'fn f1(',1)
        cls.quiet+=cls.functions['f29'].replace(b'fn f29(',b'fn f0(',1).replace(b'"function":"f28"',b'"function":"f1"')

    def observe(self,hardware,lease_result=4,body=None):
        model=ReleaseModel(body or self.functions['f30'],self.quiet,hardware,lease_result)
        result=model.call('f0',[0x1234000,3],hardware)
        return result,model.calls

    def test_complete_original_inverse(self):
        self.assertEqual(self.proof['functions'],31);self.assertEqual(len(self.proof['unchanged_owner_functions']),28)
        self.assertTrue(self.proof['complete_quiet_inverse'])
        self.assertEqual(self.quiet,builder.quiet.SOURCE.read_bytes())
        self.assertEqual(list(self.functions),['f'+str(n) for n in range(31)])

    def test_only_two_new_exports(self):
        self.assertEqual(self.source.decode().splitlines()[1],
            'exports(f0,f1,f2,f3,f4,f17,f19,f21,f22,f25,f26,f27,f29,f30)')
        self.assertNotIn('f28',builder.EXPORTS)

    def test_healthy_order_and_operation(self):
        self.assertEqual(self.observe(reader.Hardware()),(4,[('f29',),('f21',0x1234000,3,1)]))

    def test_stale_lease_result_is_propagated(self):
        self.assertEqual(self.observe(reader.Hardware(),0),(0,[('f29',),('f21',0x1234000,3,1)]))

    def test_lease_result_is_not_fabricated(self):
        self.assertEqual(self.observe(reader.Hardware(),0xffff)[0],0xffff)

    def test_dirty_lvt_never_enters_lease(self):
        self.assertEqual(self.observe(reader.Hardware(registers={reader.LVT:0x51})),(0,[('f29',)]))

    def test_all_quiet_refusal_classes(self):
        cases=[reader.Hardware(flags=(514,2)),reader.Hardware(msr=0xfee00000),
            reader.Hardware(registers={reader.ID:1<<24}),reader.Hardware(registers={reader.TPR:1}),
            reader.Hardware(registers={reader.LVT:0x51}),reader.Hardware(registers={reader.CURRENT:1}),
            reader.Hardware(registers={reader.ISR[0]:1}),reader.Hardware(registers={reader.IRR[0]:1}),
            reader.Hardware(masks=(254,255)),reader.Hardware(flags=(2,514))]
        for hardware in cases:
            with self.subTest(code=reader.reference(hardware)):
                self.assertEqual(self.observe(hardware),(0,[('f29',)]))

    def test_all_interrupt_bank_edges(self):
        for address in (*reader.ISR,*reader.IRR):
            for bit in (1,1<<31):
                with self.subTest(address=address,bit=bit):
                    self.assertEqual(self.observe(reader.Hardware(registers={address:bit})),(0,[('f29',)]))

    def test_delivery_status_bit_still_accepted(self):
        self.assertEqual(self.observe(reader.Hardware(registers={reader.LVT:0x30051}))[0],4)

    def test_inverted_branch_changes_observed_safety_result(self):
        changed=self.functions['f30'].replace(b'branch v4 release(v0,v1) no()',b'branch v4 no() release(v0,v1)')
        self.assertEqual(self.observe(reader.Hardware(registers={reader.LVT:0x51}),body=changed)[0],4)
        self.assertNotEqual(builder.sha(self.source.replace(self.functions['f30'],changed)),builder.SOURCE_SHA256)

    def test_changed_parent_and_quiet_sources_refused(self):
        normalized,_=builder.owner.alpha.normalize(builder.owner.alpha.SOURCE.read_bytes().decode())
        normalized,_=builder.owner.admission.remove_empty_lines(normalized);parent=normalized.encode()
        for a,b in ((parent.replace(b'"value":1}',b'"value":0}',1),self.quiet),
                    (parent,self.quiet.replace(b'"value":512}',b'"value":0}',1))):
            with self.assertRaises(ValueError):builder.compose(a,b)

    def test_unknown_source_callee_refused(self):
        changed=self.functions['f30'].replace(b'"function":"f29"',b'"function":"f28"')
        with self.assertRaises(ValueError):self.observe(reader.Hardware(),body=changed)


@unittest.skipUnless(NATIVE_REPORT,'Pass --native-report for saved-object adversarial controls')
class NativeControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report=builder.verify(NATIVE_REPORT)
        cls.raw=builder.read(cls.report['compilations'][0]['object'])
        cls.aliased=builder.read(cls.report['object'])
        prior=json.loads(builder.read(cls.report['owner_report']))
        quiet=json.loads(builder.read(cls.report['quiet_report']))
        cls.old=builder.read(prior['compilations'][0]['object'])
        cls.quiet=builder.read(quiet['compilations'][0]['object'])

    def mutate_both(self,offset):
        changed=[]
        for raw in (self.raw,self.aliased):
            parsed=builder.owner.elf_object(raw);at=parsed['sections']['.text']['offset']+offset
            value=bytearray(raw);value[at]^=1;changed.append(bytes(value))
        # Mutate raw and renamed objects together; equality of the two copies
        # alone must not hide damage to an independently bound native region.
        with self.assertRaises(ValueError):
            builder.object_binding(*changed,self.old,self.quiet,self.report['symbol_renames'])

    def test_old_native_body_mutation(self):self.mutate_both(64954+25)
    def test_quiet_native_body_mutation(self):self.mutate_both(94059+25)
    def test_quiet_call_target_mutation(self):self.mutate_both(96116)
    def test_release_call_target_mutation(self):self.mutate_both(96337)
    def test_quiet_branch_mutation(self):self.mutate_both(0x177c0)
    def test_release_operation_mutation(self):self.mutate_both(0x17809)
    def test_old_wrapper_mutation(self):self.mutate_both(97031+12)
    def test_new_wrapper_argument_mutation(self):self.mutate_both(97495+12)

    def test_native_preservation_and_scope(self):
        binding=self.report['object_binding']
        self.assertEqual(binding['old_native_core']['bytes'],93472)
        self.assertEqual(binding['quiet_native_core']['bytes'],2579)
        self.assertEqual(binding['actual_exported_alias_count'],14)
        self.assertEqual(binding['internal_body_offsets'],dict(f21=64954,f28=93472,f29=94059,f30=96051))
        self.assertEqual(self.report['actual_compiler_executions'],2)
        self.assertFalse(self.report['runtime_qualified'])


def main():
    global NATIVE_REPORT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path)
    args,other=parser.parse_known_args()
    NATIVE_REPORT=args.native_report
    NativeControls.__unittest_skip__=not bool(NATIVE_REPORT)
    unittest.main(argv=[sys.argv[0],*other])


if __name__=='__main__':main()
