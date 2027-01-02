#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure Python reference, source and saved-observer contracts; no HIA execution."""
from __future__ import annotations
import copy
import ctypes
import json
import mmap
from pathlib import Path
import re
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/"tools"),str(ROOT/"tests")]
import author_disk_init_exec_owned_transaction_v1 as author
import disk_init_exec_owned_transaction_reference_v1 as ref
import run_disk_init_exec_owned_transaction_native_v1 as native
import check_saved_disk_init_exec_owned_transaction_native_v1 as saved


def pure_guard():
    def audit(event,args):
        if event in ("subprocess.Popen","ctypes.dlopen","ctypes.dlsym","ctypes.string_at"):
            raise AssertionError(("pure reference test attempted native execution",event))
    sys.addaudithook(audit)


def function(raw,name):
    matches = re.findall(rb"^fn "+name.encode()+rb"\([\s\S]*?^end\n",raw,re.M)
    assert len(matches) == 1
    return matches[0]



class GuardProbe:
    """Evaluate phase guard routing with opaque views and stubbed callee returns.

    This bounded source-control check never constructs the independent native
    byte oracle, executes a provider body, loads an object, or runs a compiler.
    """
    def __init__(self, raw, returns):
        self.raw = raw
        self.returns = returns
        self.calls = []
        self.writes = []

    def run(self, name, values):
        source = function(self.raw,name).decode()
        blocks = {}
        label = None
        for line in source.splitlines()[1:-1]:
            match = re.fullmatch(r"block (\w+)\((.*?)\)",line)
            if match:
                label = match[1]
                args = [part.split(":")[0] for part in match[2].split(",") if part]
                self.block_unique(blocks,label)
                blocks[label] = (args,[])
            else:
                assert label is not None
                blocks[label][1].append(line.strip())
        label, actual = "start", list(values)
        for _ in range(20):
            args, instructions = blocks[label]
            assert len(args) == len(actual)
            env = dict(zip(args,actual,strict=True))
            for line in instructions:
                branch = re.fullmatch(r"branch (\w+) (\w+)\((.*?)\) (\w+)\((.*?)\)",line)
                if branch:
                    assert type(env[branch[1]]) is bool
                    group = 2 if env[branch[1]] else 4
                    label = branch[group]
                    actual = [env[x] for x in branch[group+1].split(",") if x]
                    break
                returned = re.fullmatch(r"ret\((\w+)\)",line)
                if returned:
                    value = env[returned[1]]
                    assert type(value) is int and 0 <= value <= ref.U64
                    return value
                parsed = re.fullmatch(
                    r"(?:(\w+):(\w+)|_) = ([\w.]+)\((.*?)\)(?: (\{.*\}))?",line)
                assert parsed is not None,("unsupported guard instruction",line)
                target,kind,operation,arguments,meta = parsed.groups()
                args = [env[x] for x in arguments.split(",") if x]
                metadata = json.loads(meta) if meta else {}
                if operation == "const":
                    value = metadata["value"]
                elif operation == "compare.eq":
                    value = args[0] == args[1]
                elif operation == "compare.ne":
                    value = args[0] != args[1]
                elif operation == "bool.and":
                    assert all(type(x) is bool for x in args)
                    value = args[0] and args[1]
                elif operation == "select":
                    assert type(args[0]) is bool
                    value = args[1] if args[0] else args[2]
                elif operation == "int.cast":
                    assert metadata["mode"] in ("wrap","zext")
                    assert kind in ("u8","u16","u32","u64","usize")
                    bits = 64 if kind == "usize" else int(kind[1:])
                    value = args[0] & ((1 << bits)-1)
                elif operation in ("borrow.read_range","borrow.mut_range"):
                    assert len(args) == 3
                    value = (operation,*args)
                elif operation == "loan.end":
                    value = None
                elif operation == "call":
                    callee = metadata["function"]
                    if callee == "eot_retire_rollback":
                        value = self.run(callee,args)
                    elif callee == "eot_owned_put":
                        assert len(args) == 3
                        self.writes.append((args[1],args[2]))
                        value = 0
                    else:
                        assert callee in self.returns,("unexpected phase call",callee)
                        self.calls.append((callee,tuple(args)))
                        value = self.returns[callee]
                else:
                    raise AssertionError(("unsupported guard operation",operation))
                if target:
                    env[target] = value
            else:
                raise AssertionError(("guard block has no terminator",label))
        raise AssertionError("guard routing exceeded finite block bound")

    @staticmethod
    def block_unique(blocks,label):
        assert label not in blocks


def guard_forward(raw,name,arguments,expected):
    probe = GuardProbe(raw,{author.RESERVE:0,author.BIND:0,author.OWNER_ABORT:0})
    observed = probe.run(name,arguments)
    assert observed == expected,("full-u64 guard forwarding",observed,expected)
    assert probe.calls == [],("provider reached after nonzero predecessor",probe.calls)
    assert probe.writes == [],("record written after nonzero predecessor",probe.writes)
    return probe


class PhaseGuardContracts(unittest.TestCase):
    statuses = (1,2,1 << 32,(1 << 32)+7,1 << 63,ref.U64,ref.neg(5),ref.neg(16))

    def test_nonzero_predecessors_forward_every_bit_without_provider_or_record_write(self):
        raw = author.source()
        for status in self.statuses:
            guard_forward(raw,"eot_reserve_observe",(status,"context","work"),status)
            for arguments in ((status,0,"context","work"),(0,status,"context","work"),
                              (status,ref.neg(12),"context","work")):
                guard_forward(raw,"eot_bind_observe",arguments,status)
            for arguments in ((status,0,0,"context","work"),(0,status,0,"context","work"),
                              (status,ref.neg(12),ref.neg(5),"context","work"),
                              (0,status,ref.neg(5),"context","work")):
                guard_forward(raw,"eot_rollback_observe",arguments,status)
        guard_forward(raw,"eot_rollback_observe",(0,0,0,"context","work"),0)

    def test_admitted_reserve_and_bind_record_the_actual_complete_callee_return(self):
        raw = author.source()
        for status in (0,*self.statuses):
            for helper,callee,args,mask,offset in (
                ("eot_reserve_observe",author.RESERVE,(0,"context","work"),3,65568),
                ("eot_bind_observe",author.BIND,(0,0,"context","work"),7,65576)):
                probe = GuardProbe(raw,{callee:status})
                self.assertEqual(probe.run(helper,args),status)
                self.assertEqual([name for name,_ in probe.calls],[callee])
                self.assertEqual(probe.writes,[(65552,mask),(offset,status)])

    def test_rollback_retains_full_abort_failure_and_selects_bind_error_only_on_zero(self):
        for binder in self.statuses:
            for aborted in (0,*self.statuses):
                probe = GuardProbe(author.source(),{author.OWNER_ABORT:aborted})
                result = probe.run("eot_rollback_observe",(0,0,binder,"context","work"))
                self.assertEqual(result,binder if aborted == 0 else aborted)
                self.assertEqual([name for name,_ in probe.calls],[author.OWNER_ABORT])
                self.assertEqual(probe.writes,[(65552,15),(65584,aborted)])

    def test_main_preflight_refusal_never_enters_a_mutating_phase(self):
        for status in self.statuses:
            probe = GuardProbe(author.source(),{"eot_preflight":status})
            self.assertEqual(probe.run(author.EXPORT,("raw","context","work")),status)
            self.assertEqual([name for name,_ in probe.calls],["eot_preflight"])
            self.assertEqual(probe.writes,[])

    def test_low32_guard_mutants_are_rejected_by_executed_control_flow(self):
        for name,args in (
            ("eot_reserve_observe",(1 << 32,"context","work")),
            ("eot_bind_observe",(1 << 32,0,"context","work")),
            ("eot_rollback_observe",(1 << 32,0,ref.neg(5),"context","work"))):
            raw = author.source()
            body = function(raw,name)
            start = re.search(rb"(?m)^block start\(.*\)\n",body)
            injected = b'  probe_cut:u32 = int.cast(prepare_status) {"mode":"wrap"}\n'
            changed = body[:start.end()]+injected+body[start.end():]
            changed = changed.replace(b"compare.eq(prepare_status,",b"compare.eq(probe_cut,",1)
            mutant = raw.replace(body,changed,1)
            with self.assertRaises(AssertionError):
                guard_forward(mutant,name,args,1 << 32)

    def test_removed_guard_mutants_reach_a_provider_and_are_rejected(self):
        for name,args in (
            ("eot_reserve_observe",(ref.neg(12),"context","work")),
            ("eot_bind_observe",(ref.neg(12),0,"context","work")),
            ("eot_rollback_observe",(ref.neg(12),0,ref.neg(5),"context","work"))):
            raw = author.source();body = function(raw,name)
            changed = re.sub(rb"(?m)^  branch \w+ ",
                b'  probe_yes:bool = const() {"value":true}\n  branch probe_yes ',body,count=1)
            with self.assertRaises(AssertionError):
                guard_forward(raw.replace(body,changed,1),name,args,ref.neg(12))

    def test_truncated_forwarding_mutants_are_rejected(self):
        for name,args in (
            ("eot_reserve_observe",(1 << 32,"context","work")),
            ("eot_bind_observe",(1 << 32,0,"context","work")),
            ("eot_rollback_observe",(1 << 32,0,0,"context","work"))):
            raw = author.source();body = function(raw,name)
            old = b"block forward(status:u64)\n  ret(status)"
            replacement = (b"block forward(status:u64)\n"
                b'  probe_cut:u32 = int.cast(status) {"mode":"wrap"}\n'
                b'  probe_wide:u64 = int.cast(probe_cut) {"mode":"zext"}\n'
                b"  ret(probe_wide)")
            self.assertIn(old,body)
            with self.assertRaises(AssertionError):
                guard_forward(raw.replace(body,body.replace(old,replacement,1),1),name,args,1 << 32)


def unit_metadata_fixture(case,directory):
    """Transient observer-format test data, never a native/build qualification."""
    directory.mkdir()
    initial,_ = ref.fixture(case)
    allocations = []
    for i,size in enumerate(ref.ROOT_BYTES):
        mapped = ((size+64+mmap.PAGESIZE-1)//mmap.PAGESIZE)*mmap.PAGESIZE
        base = 0x10000000+i*0x1000000
        allocations.append(dict(address=base+mapped-size,bytes=size,mapped_base=base,
                                mapped_bytes=mapped,readonly=i == 0,guard_end=True))
    receipt = dict(name=case.name,status="PASS",source_fault=case.fault,steps=[],
                   planned=ref.describe(case),root_allocations=allocations,
                   all_roots_continuously_owned=True,no_host_writes_between_calls=True,
                   native_return_not_inferred_from_observation=True,whole_buffers_compared_bytes=645840)
    for i,step in enumerate(ref.sequence(case)):
        path = directory/f'{i:02d}-{step["action"]}'
        path.mkdir()
        before,after = path/"roots-before.bin",path/"roots-after.bin"
        before.write_bytes(b"".join(step["before"]));after.write_bytes(b"".join(step["after"]))
        receipt["steps"].append(dict(
            action=step["action"],export=step["export"],status="PASS",
            subject_call_started=True,subject_call_returned=True,
            before=native.identity(before),after=native.identity(after),
            actual_root_addresses=[row["address"] for row in allocations],
            lengths=step["lengths"],current_return=step["current"],
            actual_status=step["result"],
            complete_roots_and_mappings=[
                saved.memory_expected(a,b,j) for j,(a,b) in enumerate(zip(initial,step["after"],strict=True))],
            actual_observation_words=[ref.word(step["after"][2],65536+8*j) for j in range(8)],
            actual_lease_phase=ref.word(step["after"][2],96),
            actual_context_metadata_sha256=ref.sha(step["after"][1][4096:8192]),
            complete_independent_bytes_matched=True))
    receipt["actual_subject_calls"] = len(receipt["steps"])
    native.write_json(directory/"receipt.json",receipt)
    return receipt


class SourceContracts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = native.source_rows()

    def test_generated_source_and_complete_contract(self):
        self.assertEqual(author.source(),author.SOURCE.read_bytes())
        self.assertEqual(author.contract(author.source()),json.loads(author.ABI.read_bytes()))

    def test_exact_graph_counts_and_ordinary_profiles(self):
        all_records = [record for row in self.rows for record in native.source_abi(row["source"])]
        self.assertEqual((len(self.rows),len(all_records),sum(r[6] for r in all_records)),(22,53,28))
        self.assertEqual(sum(r[1] == 2 for r in all_records),30)
        self.assertEqual(sum(row["profile"] == "views" for row in self.rows),5)
        self.assertEqual(sum(row["profile"] == "disjoint" for row in self.rows),17)

    def test_four_real_current_imports_and_no_privileged_source(self):
        records = native.source_abi(author.source())
        self.assertEqual([(r[0],r[6]) for r in records if r[1] == 1],
                         [(author.PREPARE,1),(author.RESERVE,1),(author.OWNER_ABORT,2),(author.BIND,1)])
        for row in self.rows:
            self.assertNotIn(b"privilege",row["source"])
            self.assertNotIn(b"x86.",row["source"])

    def test_record_origin_fields_and_called_masks(self):
        contract = author.contract(author.source())
        self.assertEqual([f["offset"] for f in contract["record"]["fields"]],list(range(0,64,8)))
        self.assertEqual([f["name"] for f in contract["record"]["fields"]],
                         ["magic","version","called_mask","prepare_status","reserve_status",
                          "bind_status","abort_status","returned_status"])
        for index in (3,4,5,6):
            self.assertIn("actual u64",contract["record"]["fields"][index]["origin"])
        self.assertFalse(contract["record"]["authority"])

    def test_completed_packet_loan_precedes_reuse(self):
        body = function(author.source(),author.EXPORT)
        call = body.index(b'{"function":"'+author.PREPARE.encode()+b'"}')
        self.assertLess(call,body.index(b"loan.end",call))
        self.assertLess(body.index(b"loan.end",call),body.index(b'"function":"eot_retire_prepare"'))
        main = function(author.source(),author.EXPORT)
        sequence = [author.PREPARE.encode(),b"eot_retire_prepare",b"eot_reserve_observe",b"eot_bind_observe",
                    b"eot_rollback_observe",b"eot_complete"]
        positions = [main.index(b'"function":"'+name+b'"') for name in sequence]
        self.assertEqual(positions,sorted(positions))
        for caller,target in (("eot_reserve_observe",author.RESERVE),
                              ("eot_bind_observe",author.BIND),
                              ("eot_rollback_observe",author.OWNER_ABORT)):
            self.assertEqual(function(author.source(),caller).count(
                b'{"function":"'+target.encode()+b'"}'),1)

    def test_compact_provider_retains_every_original_packet_helper(self):
        frozen = native.prepare.frozen.SOURCE.read_bytes()
        compact = native.prepare.SOURCE.read_bytes()
        functions = lambda data: re.findall(rb"(?m)^fn [\s\S]*?^end$",data)
        self.assertEqual(functions(compact)[5:],functions(frozen)[1:])
        self.assertEqual(len(functions(compact)[5:]),22)
        self.assertEqual(author.PREPARE,native.prepare.EXPORT)


    def test_rollback_observation_is_after_the_actual_call_and_all_loan_endings(self):
        raw = author.source()
        body = function(raw,"eot_rollback_observe")
        actual = body.index(b'{"function":"'+author.OWNER_ABORT.encode()+b'"}')
        retired = body.index(b'{"function":"eot_retire_rollback"}')
        ended = [m.start() for m in re.finditer(rb"loan\.end",body)]
        self.assertEqual(len(ended),3)
        self.assertTrue(all(actual < at < retired for at in ended))
        leaf = function(raw,"eot_retire_rollback")
        self.assertNotIn(author.OWNER_ABORT.encode(),leaf)
        self.assertNotIn(author.RESERVE.encode(),leaf)
        self.assertNotIn(b"loan.",leaf)

    def test_new_owner_identity_is_a_bound_const_only_provider(self):
        owner = next(row for row in self.rows if row["role"] == "owner")
        binding = native.compact_owner.source_binding()
        self.assertEqual(owner["origin"],binding["source"])
        self.assertEqual(owner["source_sha256"],binding["sha256"])
        self.assertEqual(binding["parent_sha256"],native.compact_owner.PARENT_SHA)
        self.assertEqual(binding["removed_constants"],141)
        self.assertNotEqual(binding["sha256"],binding["parent_sha256"])

    def test_fault_sources_change_only_the_owned_caller(self):
        ordinary = {row["role"]:row["source"] for row in self.rows}
        for fault in author.FAULTS:
            changed = {row["role"]:row["source"] for row in native.source_rows(fault)}
            self.assertEqual({role for role in ordinary if ordinary[role] != changed[role]},{"owned"})
            for name in re.findall(rb"^fn (\w+)\(",ordinary["owned"],re.M):
                if name.decode() != "eot_bind_observe":
                    self.assertEqual(function(ordinary["owned"],name.decode()),
                                     function(changed["owned"],name.decode()))
            self.assertEqual(native.source_abi(changed["owned"]),native.source_abi(ordinary["owned"]))

    def test_source_control_is_an_actual_byte_fault_before_original_binder(self):
        for fault in author.FAULTS:
            body = function(author.source(fault),"eot_bind_observe")
            self.assertLess(body.index(b"owned_fault_write"),body.index(b'"function":"'+author.BIND.encode()+b'"'))
            self.assertEqual(body.count(b"owned_fault_write:u32 = call"),1)
            self.assertEqual(body.count(b"owned_fault_meta_write:u32 = call"),int(fault.endswith("stale-pmm")))
            self.assertNotIn(b'owned_fault_value:u64 = const() {"value":0}',body)

    def test_explicit_abort_clears_outputs_only_after_actual_success(self):
        body = function(author.source(),author.ABORT)
        self.assertLess(body.index(b'"function":"'+author.OWNER_ABORT.encode()+b'"'),body.index(b"block revoked"))
        self.assertLess(body.index(b"block revoked"),body.index(b"owned_retire_at"))
        refused = body[body.index(b"block refused"):body.index(b"block invalid")]
        self.assertNotIn(b"buffer.fill",refused)
        self.assertNotIn(b"owned_put",refused)


class IndependentReference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {case.name:case for case in ref.cases()}
        cls.steps = {name:ref.sequence(case) for name,case in cls.cases.items()}

    def test_complete_matrix_counts(self):
        summary = ref.summary()
        self.assertEqual((summary["cases"],summary["original_cases"],summary["source_fault_cases"]),(21,19,2))
        self.assertEqual((summary["top_level_native_calls"],summary["returned_zero"],summary["returned_refusal"]),(55,29,26))
        self.assertFalse(summary["source_interpreter_used"])
        self.assertFalse(summary["expected_bytes_learned_from_native"])

    def test_inputs_contain_no_ready_lease_or_produced_observation(self):
        for case in ref.cases():
            r,c,w = ref.fixture(case)[0]
            if case.mutation != "busy-receipt":
                self.assertEqual(w[:256],bytes(256))
            self.assertNotEqual(w[65536:65544],b"HKXTC001")
            self.assertNotEqual(w[132096:132104],b"HKEXCP01")
            self.assertEqual((len(r),len(c),len(w)),ref.ROOT_BYTES)

    def test_first_free_frames_and_complete_metadata(self):
        case = self.cases["one-arena-complete"]
        roots,arena = ref.fixture(case)
        self.assertEqual([p for _,_,p in arena.choices],[ref.ownership.LOW+4096*i for i in range(6,14)])
        observed = self.steps[case.name][0]["after"]
        self.assertEqual(observed[1][4096:8192],arena.after)
        self.assertEqual(observed[2][12288:16384],arena.before)
        self.assertEqual(observed[2][16384:20480],arena.after)
        self.assertEqual(observed[2][:256],arena.receipt())
        self.assertEqual(observed[1][:4096]+observed[1][8192:],roots[1][:4096]+roots[1][8192:])

    def test_two_arenas_use_original_index_order(self):
        _,arena = ref.fixture(self.cases["two-arenas-complete"])
        self.assertEqual([(a,p) for a,p,_ in arena.choices],[(0,6),(0,7),*[(1,p) for p in range(6)]])

    def test_all_lease_scratch_bytes_are_modelled(self):
        w = self.steps["one-arena-complete"][0]["after"][2]
        self.assertEqual(w[256:288],ref.words(2,0,0,0))
        self.assertEqual(w[288:312],ref.words(0,10,ref.U64))
        self.assertEqual(w[312:320],bytes(8))
        self.assertEqual(w[320:4416],w[16384:20480])
        self.assertEqual(w[4416:8512],w[16384:20480])
        self.assertEqual(w[8512:8768],w[:256])
        self.assertEqual(w[8768:12288],bytes(3520))

    def test_all_eight_binding_records_and_six_pages(self):
        w = self.steps["one-arena-complete"][0]["after"][2]
        for i,source in enumerate(ref.PAGE_SOURCES+(ref.U64,ref.U64-1)):
            self.assertEqual(w[20736+32*i:20768+32*i],
                             ref.words(i,ref.word(w,128+8*i),source,24576+4096*i))
            if i < 6:
                self.assertEqual(w[24576+4096*i:28672+4096*i],
                                 w[132096+source:132096+source+4096])
        self.assertEqual(w[20992:24576],bytes(3584))

    def test_shadow_permissions_and_full_padding(self):
        w = self.steps["one-arena-complete"][0]["after"][2]
        pd,pt = w[49152:53248],w[53248:57344]
        self.assertEqual(ref.word(pd),ref.word(w,184)|7)
        self.assertEqual(pd[8:],bytes(4088))
        expected = bytearray(4096)
        ref.put(expected,0,ref.word(w,136)|5)
        ref.put(expected,16,ref.word(w,128)|ref.NX|7)
        for i in range(4):
            ref.put(expected,32+8*i,ref.word(w,144+8*i)|ref.NX|7)
        self.assertEqual(pt,expected)

    def test_terminal_pending_and_tables_are_fully_separate(self):
        before,after = self.steps["one-arena-complete"][1]["before"],self.steps["one-arena-complete"][1]["after"]
        self.assertEqual(after[:2],before[:2])
        self.assertEqual(after[2][:65600],before[2][:65600])
        self.assertEqual(after[2][98368:],before[2][98368:])
        self.assertEqual(after[2][73792:81984],bytes(8192))
        self.assertEqual(after[2][94272:98368],bytes(4096))
        self.assertEqual(after[2][81984:81992],b"HKXTT001")
        self.assertEqual(after[2][71744:71752],b"HKXMM001")

    def test_anonymous_old_image_selects_opposite_bank(self):
        step = self.steps["anonymous-old-image-complete"][1]
        c,w = step["after"][1:]
        self.assertEqual(ref.word(c,280),1)
        self.assertEqual(ref.word(w,81984+120),0)
        self.assertEqual(ref.word(w,81984+128),ref.word(c,80))
        self.assertEqual(w[94272:98368],bytes(4096))

    def test_high_syscall_number_full_snapshot(self):
        step = self.steps["high-syscall-number-full-frame"][0]
        self.assertEqual(ref.word(step["before"][0],112),(1<<63)|59)
        self.assertEqual(step["result"],0)
        self.assertEqual(step["after"][2][132096+390080:132096+390240],step["before"][0])

    def test_prepare_refusal_does_not_allocate(self):
        step = self.steps["prepare-invalid-owned-vectors"][0]
        self.assertEqual(step["result"],ref.neg(14))
        self.assertEqual(step["after"][1],step["before"][1])
        self.assertEqual(step["after"][2][:65536],bytes(65536))
        self.assertEqual([ref.word(step["after"][2],65536+8*i) for i in range(2,8)],
                         [1,ref.neg(14),ref.U64,ref.U64,ref.U64,ref.neg(14)])

    def test_capacity_refusal_keeps_original_metadata_and_no_receipt(self):
        step = self.steps["reserve-insufficient-free-pages"][0]
        self.assertEqual(step["result"],ref.neg(12))
        self.assertEqual(step["after"][1],step["before"][1])
        self.assertEqual(step["after"][2][:256],bytes(256))
        self.assertEqual(step["after"][2][16384:20480],bytes(4096))
        self.assertEqual(ref.word(step["after"][2],65536+16),3)
        self.assertEqual(ref.word(step["after"][2],65536+48),ref.U64)

    def test_shape_and_busy_refusals_leave_all_roots_unchanged(self):
        for name in ("shape-raw","shape-context","shape-workspace","initial-authoritative-receipt-busy"):
            step = self.steps[name][0]
            self.assertEqual(step["after"],step["before"])

    def test_tables_receive_full_actual_negative_current(self):
        for name in ("prepare-other-syscall","prepare-invalid-owned-vectors","reserve-insufficient-free-pages"):
            first,second = self.steps[name]
            self.assertEqual((second["current"],second["result"]),(first["result"],first["result"]))
            self.assertEqual(second["after"][2][65600:98368],bytes(32768))

    def test_each_terminal_refusal_is_followed_by_real_abort_plan(self):
        for name,status in (("pending-rejects-old-config",ref.neg(22)),
                            ("pending-rejects-existing-record",ref.neg(16)),
                            ("pending-rejects-generation-limit",ref.neg(22)),
                            ("terminal-rejects-active-table-tail",ref.neg(22))):
            first,table,abort = self.steps[name]
            self.assertEqual((first["result"],table["result"],abort["result"]),(0,status,0))
            self.assertEqual(abort["action"],"abort")
            self.assertEqual(abort["after"][1],first["before"][1])
            self.assertEqual(abort["after"][2][:256],bytes(256))
            self.assertEqual(abort["after"][2][65600:98368],bytes(32768))

    def test_bind_fault_rolls_back_with_exact_current_fields(self):
        steps = self.steps["control-binder-refusal-real-rollback"]
        first = steps[0];w = first["after"][2]
        self.assertEqual(first["result"],ref.neg(5))
        self.assertEqual(first["after"][1],first["before"][1])
        self.assertEqual(w[:256],bytes(256))
        self.assertEqual([ref.word(w,65536+8*i) for i in range(2,8)],[15,0,0,ref.neg(5),0,ref.neg(5)])

    def test_failed_abort_preserves_the_only_allocation_authority(self):
        first = self.steps["control-binder-refusal-stale-pmm-retains-lease"][0]
        c,w = first["after"][1:]
        self.assertEqual(first["result"],ref.neg(16))
        self.assertEqual(ref.word(w,96),1)
        self.assertNotEqual(c[4096:8192],first["before"][1][4096:8192])
        self.assertEqual(ref.word(c,8184),1)
        self.assertEqual([ref.word(w,65536+8*i) for i in range(2,8)],
                         [15,0,0,ref.neg(5),ref.neg(16),ref.neg(16)])

    def test_handoff_only_changes_the_phase_word(self):
        step = self.steps["one-arena-complete"][2]
        w = bytearray(step["before"][2]);ref.put(w,96,2)
        self.assertEqual(step["after"],(step["before"][0],step["before"][1],bytes(w)))

    def test_post_handoff_abort_never_resurrects_phase_one(self):
        step = self.steps["post-handoff-abort-refused"][-1]
        self.assertEqual(step["result"],ref.neg(16))
        self.assertEqual(step["before"],step["after"])
        self.assertEqual(ref.word(step["after"][2],96),2)

    def test_post_handoff_tables_clear_private_outputs_without_freeing(self):
        step = self.steps["post-handoff-tables-refused"][-1]
        self.assertEqual(step["result"],ref.neg(16))
        self.assertEqual(step["after"][:2],step["before"][:2])
        self.assertEqual(step["after"][2][:65600],step["before"][2][:65600])
        self.assertEqual(step["after"][2][65600:98368],bytes(32768))
        self.assertEqual(ref.word(step["after"][2],96),2)


class SavedContracts(unittest.TestCase):
    def test_json_integer_key_normalization_and_collision(self):
        native.same_json({0:[1,True]},{"0":[1,True]},"valid normalized keys")
        with self.assertRaisesRegex(AssertionError,"collision"):
            native.normalized({0:1,"0":2})
        with self.assertRaises(AssertionError):
            native.same_json({"count":True},{"count":1},"bool is not int")

    def test_status_comparison_does_not_truncate(self):
        with self.assertRaises(AssertionError):
            native.same_json({"status":1<<32},{"status":0},"full u64")
        self.assertNotEqual(ref.neg(0x100000005),ref.neg(5))

    def test_ordinary_metadata_test_receipt_is_not_a_build_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)/"format-only"
            case = ref.cases()[0]
            receipt = unit_metadata_fixture(case,directory)
            self.assertEqual(saved.inspect_case(case,directory,receipt)["calls"],3)
            self.assertNotIn("graphs",receipt)
            self.assertNotIn("toolchain_restoration",receipt)
            self.assertFalse((directory/"report.json").exists())

    def test_all_twelve_updated_identity_controls_reach_semantic_oracle(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary)
            cases = {case.name:case for case in ref.cases()}
            source = base/"metadata-only-format-fixtures";source.mkdir()
            needed = {row[1] for row in saved.CONTROLS}
            for name in needed:
                unit_metadata_fixture(cases[name],source/name)
            for control in saved.CONTROLS:
                with self.subTest(control=control[0]):
                    case,receipt = saved.make_control(control,source/control[1],base/control[0])
                    with self.assertRaisesRegex(AssertionError,"semantic (complete bytes|full-width return)"):
                        saved.inspect_case(case,base/control[0],receipt)

    def test_missing_native_return_and_changed_root_identity_rejected(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/"metadata-only"
            case = ref.cases()[0]
            receipt = unit_metadata_fixture(case,path)
            missing = copy.deepcopy(receipt);missing["steps"][1]["subject_call_returned"] = False
            with self.assertRaisesRegex(AssertionError,"actually|actual original"):
                saved.inspect_case(case,path,missing)
            changed = copy.deepcopy(receipt);changed["steps"][1]["actual_root_addresses"][2] += 4096
            with self.assertRaisesRegex(AssertionError,"same original allocations"):
                saved.inspect_case(case,path,changed)

    def test_boolean_call_count_is_not_a_count(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)/"metadata-only"
            case = ref.cases()[0]
            receipt = unit_metadata_fixture(case,path)
            receipt["actual_subject_calls"] = True
            with self.assertRaisesRegex(AssertionError,"call and byte counts"):
                saved.inspect_case(case,path,receipt)

    def test_missing_or_short_root_bytes_rejected(self):
        with self.assertRaisesRegex(AssertionError,"three-root dump"):
            saved.roots(bytes(645839))

    def test_complete_root_semantics_catch_unreported_tail_change(self):
        expected = bytes(4096)
        changed = bytearray(expected);changed[-1] = 1
        with self.assertRaisesRegex(AssertionError,"semantic complete bytes"):
            saved.semantic_bytes(bytes(changed),expected,"metadata tail")


if __name__ == "__main__":
    pure_guard()
    unittest.main()
