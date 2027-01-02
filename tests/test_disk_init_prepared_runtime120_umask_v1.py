#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure checks of original umask stimuli, complete roots and source derivation."""
from __future__ import annotations
from pathlib import Path
import copy,struct,sys,tempfile,unittest
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import disk_init_prepared_runtime120_umask_reference_v1 as oracle
import test_disk_init_prepared_runtime120_default_vm_reference_v1 as fixtures
import author_disk_init_prepared_runtime120_umask_v1 as author
class PreparedUmaskTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.folder=Path(self.tmp.name)
        self.allocation=fixtures.vm.shared.coordinator.fixture([(fixtures.vm.shared.coordinator.LOW,128*4096,1,1)])
    def value(self,variant="a",prefix=16):
        f=fixtures.fixture(self.folder,"runtime",variant)
        f["program"]["plan"]=oracle.original.plan(variant,prefix)
        f["program"]["actual_syscall_goal"]=prefix
        return f
    def expected(self,f):
        return oracle.expected(f,fixtures.SYMBOLS,self.allocation["pool"],self.allocation["claim"])
    def test_all_32_original_prefixes_preserve_complete_public_and_prepared_roots(self):
        for v in ("a","b"):
            for n in range(1,17):
                with self.subTest(variant=v,prefix=n):
                    r=self.expected(self.value(v,n))
                    self.assertEqual(len(r["rows"]),n)
                    self.assertEqual(r["owners"],r["initial_owners"])
                    self.assertEqual(r["physical"],{})
                    self.assertEqual(r["copy_plan_request"],bytes(64))
                    self.assertEqual(r["copy_plan"],bytes(192))
    def test_exact_full_width_request_survives_mask_projection(self):
        r=self.expected(self.value("a",4));row=r["rows"][-1];arg=(1<<63)|(1<<32)|0o077
        rdi_at=oracle.support.raw.SAVED_ORDER.index("rdi")*8
        self.assertEqual(struct.unpack_from("<Q",row["saved"],rdi_at)[0],arg)
        self.assertEqual(row["fs"]["mask_after"],0o077);self.assertEqual(row["fs"]["revision_after"],2)
        self.assertEqual(r["private_request"],row["saved"]+bytes(8))
    def test_legacy_calls_preserve_last_complete_private_request(self):
        a=self.expected(self.value("a",4));b=self.expected(self.value("a",6))
        self.assertEqual(a["private_request"],b["private_request"]);self.assertEqual(a["fs"],b["fs"])
        self.assertNotEqual(a["context"],b["context"])
    def test_full_number_and_x32_selection_retain_original_contract(self):
        a,b=self.expected(self.value("a",8))["rows"][-2:]
        self.assertEqual(a["full_number"],oracle.original.HIGH|95);self.assertTrue(a["fs"]["selected"])
        self.assertFalse(b["fs"]["selected"]);self.assertEqual(b["signed_result"],-38)
    def test_exact_authored_revision_history(self):
        rows=self.expected(self.value())["rows"]
        self.assertEqual([x["fs"]["revision_after"] for x in rows],[1,1,2,2,2,2,3,3,4,4,4,5,5,6,6,6])
    def test_modified_plan_or_repeated_goal_is_rejected(self):
        f=self.value();f["program"]["plan"]=copy.deepcopy(f["program"]["plan"]);f["program"]["plan"][3]["rdi"]^=1
        with self.assertRaises(AssertionError):self.expected(f)
        for goal in (32,True):
            f=self.value();f["program"]["actual_syscall_goal"]=goal
            with self.assertRaises(AssertionError):self.expected(f)
    def test_original_input_byte_drift_is_rejected(self):
        for kind in ("program","payload"):
            f=self.value();p=Path(f["program"]["path"] if kind=="program" else f["files"]["/vfs/alpha.bin"]["payload_path"])
            raw=bytearray(p.read_bytes());raw[-1]^=1;p.write_bytes(raw)
            with self.subTest(kind=kind),self.assertRaises(AssertionError):self.expected(f)
    def test_pid_route_changes_exactly_the_documented_public_result(self):
        f=self.value("a",2)
        old=oracle.original.expected(f,connected=True);new=self.expected(f)
        self.assertEqual(old["rows"][-1]["signed_result"],-38)
        self.assertEqual(new["rows"][-1]["signed_result"],1)
        for key in ("fs","private_request","state","stack","code"):
            self.assertEqual(old[key],new[key])
        before=self.expected(self.value("a",1))
        self.assertEqual(new["rows"][-1]["packet"],before["rows"][-1]["packet"])
        self.assertEqual(new["rows"][-1]["arena"],before["rows"][-1]["arena"])
        self.assertEqual(new["explicit_prepared_pid_routes"],1)
    def test_later_vfs_call_retains_the_full_original_private_transition(self):
        f=self.value("a",5);new=self.expected(f);old=oracle.original.expected(f,connected=True)
        for key in old["rows"][-1]:self.assertEqual(new["rows"][-1][key],old["rows"][-1][key])
        self.assertEqual(new["context"],old["context"])
    def test_complete_expected_oracle_inverse_records_only_two_explicit_edits(self):
        source,changes=author.generate("expected")
        self.assertEqual(len(changes),2)
        self.assertEqual(author.verify("expected",source)["status"],"COMPLETE_INVERSE_PASS")
        self.assertIn("elif (call['nr'] & 0xffffffff) == 39:",source)
        with self.assertRaises(AssertionError):oracle.retained_route.expected(self.value(),connected=False)
    def test_complete_derivation_and_inverse_bindings(self):
        r=author.check();self.assertEqual(r["status"],"SOURCE_DERIVATION_PASS");self.assertEqual(len(r["generated"]),4)
    def test_unrecorded_derived_edits_are_rejected(self):
        import ast
        for kind in ("observer","controller","saved","expected"):
            source,_=author.generate(kind);ast.parse(source)
            with self.subTest(kind=kind),self.assertRaises(AssertionError):author.verify(kind,source+"# unrecorded\n")
if __name__=="__main__":
    def audit(event,args):
        if event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","socket.connect","socket.bind"):
            raise AssertionError("Pure umask checks attempted execution: "+event)
        if event=="ctypes.dlopen" and args[0] is not None:raise AssertionError("Pure checks attempted subject loading")
    sys.addaudithook(audit);unittest.main()
