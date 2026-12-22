#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author and independent-model controls; zero HIA or privileged execution."""
import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tools"),str(ROOT/"tests")]
import author_directory_workspace327_lease as author
import directory_workspace327_lease_reference as model

class LeaseSourceTests(unittest.TestCase):
    def test_complete_current_source_and_nine_helper_inverses(self):
        contract=author.check()
        kept,proof=author.retained()
        self.assertEqual(len(kept),9)
        self.assertEqual(len(proof),9)
        self.assertEqual(len(author.functions(author.SOURCE.read_text())),32)
        self.assertEqual(contract["retained_helpers"]["complete_function_inverses"],proof)

    def test_source_and_abi_mutations_refused(self):
        source=author.SOURCE.read_text();contract=json.loads(author.ABI.read_text())
        changed=source.replace('{"value":1895}','{"value":1824}',1)
        with self.assertRaisesRegex(ValueError,"Lease source"):
            author.verify_bytes(changed,contract)
        altered=copy.deepcopy(contract)
        altered["write_scope"]["mapping_damage_does_not_unlock"]=False
        with self.assertRaisesRegex(ValueError,"Lease ABI"):
            author.verify_bytes(source,altered)

    def test_exact_epoch_constants_and_no_mapping_instruction(self):
        source=author.SOURCE.read_text()
        self.assertIn('last_free:u64 = const() {"value":18446744073709551608}',source)
        self.assertIn('last_held:u64 = const() {"value":18446744073709551611}',source)
        self.assertNotIn("x86.cr3.write",source)
        self.assertNotIn("x86.invlpg",source)
        self.assertEqual(source.count("x86.atomic.cmpxchg64("),1)

    def test_optimized_author_refused(self):
        p=subprocess.run([sys.executable,"-I","-S","-B","-O",str(author.__file__),"--check"],
                         capture_output=True,timeout=10)
        self.assertNotEqual(p.returncode,0)
        self.assertIn(b"unoptimized execution",p.stderr)

class LeaseModelTests(unittest.TestCase):
    def call(self,fixture,expected,operation,**changes):
        args=dict(fixture);args.update(changes)
        status,state,detail=model.predict(**args,expected=expected,operation=operation)
        self.assertTrue(detail["model_only"])
        self.assertEqual(detail["actual_privileged_calls"],0)
        self.assertEqual(detail["actual_guest_executions"],0)
        self.assertEqual(state[256:],fixture["state"][256:])
        if status:self.assertEqual(state,fixture["state"])
        return status,state,detail

    def initialized(self):
        f=model.synthetic_fixture()
        status,state,_=self.call(f,0,0)
        self.assertEqual(status,0)
        f["state"]=state
        return f

    def held(self):
        f=self.initialized()
        status,state,_=self.call(f,0,1)
        self.assertEqual(status,0)
        f["state"]=state
        self.assertEqual(model.word(state,8),1)
        return f

    def test_domain_sequence_stale_and_cross_root(self):
        f=self.held()
        self.assertEqual(self.call(f,1,2)[0],0)
        other=model.word(f["config"],4)
        self.assertEqual(self.call(f,1,2,cr3=other)[0],model.ESTALE&model.MASK)
        status,f["state"],_=self.call(f,1,3)
        self.assertEqual(status,0)
        self.assertEqual(model.word(f["state"],8),4)
        status,f["state"],_=self.call(f,4,1,cr3=other)
        self.assertEqual(status,0)
        self.assertEqual(model.word(f["state"],8),7)
        self.assertEqual(self.call(f,1,3,cr3=other)[0],model.ESTALE&model.MASK)
        status,f["state"],_=self.call(f,7,3,cr3=other)
        self.assertEqual(status,0)
        self.assertEqual(model.word(f["state"],8),8)
        self.assertEqual(self.call(f,0,1)[0],model.ESTALE&model.MASK)

    def test_both_domains_last_epoch_release_and_exhaustion(self):
        for domain in range(2):
            with self.subTest(domain=domain):
                f=self.initialized();f["cr3"]=model.word(f["config"],3+domain)
                last=model.MASK-7
                f["state"]=model.changed(f["state"],8,last)
                status,f["state"],_=self.call(f,last,1)
                self.assertEqual(status,0)
                token=last+2*domain+1
                self.assertEqual(model.word(f["state"],8),token)
                status,f["state"],_=self.call(f,token,3)
                self.assertEqual(status,0)
                self.assertEqual(model.word(f["state"],8),model.MASK-3)
                self.assertEqual(self.call(f,model.MASK-3,1)[0],model.EOVERFLOW&model.MASK)

    def test_forged_unsafe_held_epoch_is_not_cleared(self):
        for domain,token in ((0,model.MASK-2),(1,model.MASK)):
            f=self.initialized();f["cr3"]=model.word(f["config"],3+domain)
            f["state"]=model.changed(f["state"],8,token)
            self.assertEqual(self.call(f,token,3)[0],model.EOVERFLOW&model.MASK)

    def test_nonfresh_initialize_never_clears_held_state(self):
        f=self.held()
        self.assertEqual(self.call(f,0,0)[0],model.EBUSY&model.MASK)
        self.assertEqual(self.call(f,1,0)[0],model.EINVALID&model.MASK)

    def test_both_root_guard_and_all_alias_damage_preserves_token(self):
        f=self.held()
        for domain in range(2):
            for index in (1567,1895,*range(1552,1557)):
                with self.subTest(domain=domain,index=index):
                    tables=list(f["tables"]);tables[domain]=model.changed(tables[domain],index,1)
                    self.assertEqual(self.call(f,1,3,tables=tuple(tables))[0],model.EIO&model.MASK)

    def test_first_old_boundary_last_payload_leaves_and_user_nx_bits(self):
        f=self.held()
        for domain in range(2):
            for index in (1568,1823,1824,1894):
                for flip in (4,1<<63):
                    with self.subTest(domain=domain,index=index,flip=flip):
                        tables=list(f["tables"])
                        tables[domain]=model.changed(tables[domain],index,
                                                    model.word(tables[domain],index)^flip)
                        self.assertEqual(self.call(f,1,2,tables=tuple(tables))[0],model.EIO&model.MASK)

    def test_accessed_dirty_monotone_relation(self):
        f=self.held();tables=list(f["tables"])
        for domain in range(2):
            for index in (1568,1894):
                tables[domain]=model.changed(tables[domain],index,
                                            model.word(tables[domain],index)|96)
            tables[domain]=model.changed(tables[domain],0,model.word(tables[domain],0)|32)
        self.assertEqual(self.call(f,1,2,tables=tuple(tables))[0],0)
        tables[1]=model.changed(tables[1],0,model.word(tables[1],0)|64)
        self.assertEqual(self.call(f,1,2,tables=tuple(tables))[0],model.EIO&model.MASK)

    def test_reference_workspace_is_canonical(self):
        f=self.held();refs=list(f["references"]);tables=list(f["tables"])
        refs[0]=model.changed(refs[0],1568,model.word(refs[0],1568)|32)
        tables[0]=model.changed(tables[0],1568,model.word(tables[0],1568)|32)
        self.assertEqual(self.call(f,1,2,references=tuple(refs),tables=tuple(tables))[0],
                         model.EIO&model.MASK)

    def test_every_region_pair_overlap_refused(self):
        f=model.synthetic_fixture()
        regions=(f["config_address"],f["state_address"],
                 *[model.word(f["config"],i) for i in range(3,8)])
        for i in range(7):
            for j in range(i+1,7):
                with self.subTest(left=i,right=j):
                    patch={}
                    if j==1:
                        patch["state_address"]=regions[i]
                        patch["config"]=model.changed(f["config"],13,regions[i])
                    else:
                        patch["config"]=model.changed(f["config"],j+1,regions[i])
                    self.assertEqual(self.call(f,0,0,**patch)[0],model.EINVALID&model.MASK)

    def test_mutually_bound_config_and_state_addresses(self):
        f=self.held()
        self.assertEqual(self.call(f,1,2,state_address=f["state_address"]+64)[0],
                         model.EINVALID&model.MASK)
        altered=model.changed(f["state"],5,f["config_address"]+8)
        changed=dict(f,state=altered)
        self.assertEqual(self.call(changed,1,2)[0],model.EIO&model.MASK)

    def test_claim_header_and_configuration_snapshot_refusals(self):
        f=self.held()
        for i in range(8):
            self.assertEqual(self.call(f,1,3,claim=model.changed(
                f["claim"],i,model.word(f["claim"],i)^1))[0],model.EIO&model.MASK)
        changed=dict(f,state=model.changed(f["state"],16,model.word(f["state"],16)^1))
        self.assertEqual(self.call(changed,1,3)[0],model.EIO&model.MASK)

    def test_full_width_operation_expected_and_hardware_refusals(self):
        f=self.held()
        for kwargs,expected in [({"operation":1<<32},model.EINVALID),
                                ({"rflags":514},model.EBUSY),
                                ({"cr4":32|128},model.EINVALID),
                                ({"cr3":0x430000},model.ESTALE),
                                ({"cr3_after":model.word(f["config"],4)},model.ESTALE)]:
            args=dict(kwargs);operation=args.pop("operation",2)
            self.assertEqual(self.call(f,1,operation,**args)[0],expected&model.MASK)
        self.assertEqual(self.call(f,(1<<32)|1,2)[0],model.ESTALE&model.MASK)

if __name__=="__main__":
    unittest.main()
