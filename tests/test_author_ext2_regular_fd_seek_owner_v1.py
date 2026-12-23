#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent source/semantic tests for the typed ext2 seek candidate."""
from __future__ import annotations
import functools,json,re,sys,unittest
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit("Assertions required")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"tests"),str(ROOT/"tools")]
import author_ext2_regular_fd_seek_owner_v1 as author
import ext2_regular_fd_seek_owner_v1_reference as model
import ext2_regular_fd_seek_owner_v1_cases as cases
MASK=(1<<64)-1
MAX=(1<<63)-1
RESULTS={}
@functools.lru_cache(maxsize=1)
def pure_ir(source):
    assert source.startswith("fn rseek1_position(") and "effects() entry(start)" in source
    found=list(re.finditer(r"^block (\w+)\(([^)]*)\)\n",source,re.M))
    blocks={}
    for i,m in enumerate(found):
        end=found[i+1].start() if i+1<len(found) else source.rfind("end\n")
        fields=[x.split(":") for x in m[2].split(",")] if m[2] else []
        assert all(t in ("u64","bool") for _,t in fields)
        lines=source[m.end():end].splitlines();ops=[]
        for line in lines[:-1]:
            x=re.fullmatch(r"  (\w+):(u64|bool) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?",line)
            assert x,line
            name,kind,op,args,attributes=x.groups()
            assert op in ("const","bit.and","int.add.wrap","compare.eq","compare.le","compare.lt","bool.and")
            ops.append((name,kind,op,args.split(",") if args else [],json.loads(attributes) if attributes else None))
        blocks[m[1]]=(fields,ops,lines[-1].strip())
    assert len(blocks)==len(found)
    return blocks
def interpret(source,arguments):
    blocks=pure_ir(source);label="start";arguments=list(arguments)
    for _ in range(20):
        fields,ops,term=blocks[label];assert len(fields)==len(arguments)
        env=dict(zip((n for n,_ in fields),arguments))
        for name,kind,op,args,attrs in ops:
            values=[env[a] for a in args]
            if op=="const":value=attrs["value"]
            elif op=="bit.and":value=values[0]&values[1]
            elif op=="int.add.wrap":value=(values[0]+values[1])&MASK
            elif op=="compare.eq":value=values[0]==values[1]
            elif op=="compare.le":value=values[0]<=values[1]
            elif op=="compare.lt":value=values[0]<values[1]
            else:value=values[0] and values[1]
            assert type(value) is (bool if kind=="bool" else int)
            if kind=="u64":assert 0<=value<=MASK
            env[name]=value
        m=re.fullmatch(r"ret\((\w+)\)",term)
        if m:return env[m[1]]
        m=re.fullmatch(r"jump (\w+)\(([^)]*)\)",term)
        if m:label,args=m.groups()
        else:
            m=re.fullmatch(r"branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)",term)
            assert m,term
            cond,yes,ya,no,na=m.groups();assert type(env[cond]) is bool
            label,args=(yes,ya) if env[cond] else (no,na)
        arguments=[env[x] for x in args.split(",")] if args else []
    raise AssertionError("Pure source did not terminate")

class SeekSourceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs=author.read_inputs()
        cls.raw=(ROOT/author.SOURCE_REL).read_bytes()
        cls.source=cls.raw.decode()
        cls.functions=author.functions(cls.source)
        cls.parent=author.functions(cls.inputs[author.PARENT_SOURCE].decode())
        cls.pure=cls.functions["rseek1_position"]
    def test_complete_module_inverse(self):
        self.assertEqual(author.restore_parent(self.raw,self.inputs),self.inputs[author.PARENT_SOURCE])
        self.assertEqual(len(self.functions),128)
        names=set(self.parent)-{author.DISPATCH}
        self.assertEqual(len(names),125)
        for name in names:self.assertEqual(self.functions[name],self.parent[name],name)
    def test_actual_abi_and_public_surface(self):
        abi=json.loads((ROOT/author.ABI_REL).read_bytes())
        self.assertEqual(abi["source"],{"path":author.SOURCE_REL,**author.identity(self.raw)})
        self.assertEqual(abi["exports"],json.loads(self.inputs[author.PARENT_ABI])["exports"])
        self.assertEqual(abi["imports"],json.loads(self.inputs[author.PARENT_ABI])["imports"])
        self.assertEqual(self.source.split("fn ",1)[0],self.inputs[author.PARENT_SOURCE].decode().split("fn ",1)[0])
        self.assertEqual(abi["seek_v1"]["full_source_inverse"]["unchanged_function_count"],125)
        self.assertEqual(abi["regular_v1"]["logical_size_inclusive"][1],MAX)
        self.assertEqual(author.check()["status"],"SOURCE_PASS")
    def test_pinned_parent_corruption_rejected(self):
        bad=dict(self.inputs)
        bad[author.PARENT_SOURCE]=bad[author.PARENT_SOURCE]+b"\n"
        with self.assertRaises(ValueError):author.derive_source(bad)
    def test_candidate_helper_corruption_rejected(self):
        bad=self.source.replace('fn rseek1_position(','fn bad_position(',1)
        with self.assertRaises(ValueError):author.restore_parent(bad.encode(),self.inputs)
    def test_unrelated_function_change_rejected(self):
        old=self.functions["native_ext2_regular_fd_open_v1"]
        bad=self.source.replace(old,old.replace('effects(read,write,trap)','effects(read,trap)',1),1)
        self.assertNotEqual(bad,self.source)
        with self.assertRaises(ValueError):author.restore_parent(bad.encode(),self.inputs)
    def test_metadata_blocks_never_write(self):
        seek=self.functions["rseek1_regular_seek"]
        metadata=seek[seek.index("\nblock metadata("):seek.index("\nblock position(")]
        for token in ("buffer.store","dfo_op_put","dfo_refresh","dfo_commit_cursor"):
            self.assertNotIn(token,metadata)
        markers=('{"function":"dfstat1_ext2_super_validate"}','{"function":"dfstat1_ext2_inode_get"}',
                 '{"function":"dfstat1_ext2_r16"}','{"function":"dfstat1_ext2_file_size"}',
                 '{"function":"dfstat1_ext2_r32"}')
        self.assertEqual([metadata.index(x) for x in markers],sorted(metadata.index(x) for x in markers))
        self.assertEqual(seek.count('{"function":"dfo_commit_cursor"}'),1)
        self.assertIn('{"function":"dfo_commit_cursor"}',seek[seek.index("\nblock commit("):])
        self.assertNotIn(" = call(",self.pure)
        pure_ir(self.pure)
    def test_original_ordinary_capacity_contract(self):
        capacity=author.module_capacity(self.source)
        self.assertEqual(capacity["counts"]["functions"],128)
        self.assertEqual(capacity["limits"],{"functions":128,"blocks":1536,"instructions":8192})
        self.assertEqual(json.loads((ROOT/author.ABI_REL).read_bytes())["ordinary_payload_capacity"],capacity)
        overflow=self.source+'fn capacity_overflow() -> (u64) effects() entry(start)\nblock start()\n  v0:u64 = const() {"value":0}\n  ret(v0)\nend\n'
        with self.assertRaisesRegex(ValueError,"functions capacity exceeded"):
            author.module_capacity(overflow)
        RESULTS["ordinary_payload_capacity"]=capacity
    def test_linux_ext2_size_formula(self):
        expected={1024:17247252480,2048:275415851008,4096:2196873666560}
        self.assertEqual({b:model.maximum_size(b) for b in expected},expected)
        self.assertEqual(author.MAX_BYTES,expected)
        self.assertLess(expected[4096],(12+1024+1024**2+1024**3)*4096)
        RESULTS["maximum_bytes_by_block_size"]={str(k):v for k,v in expected.items()}

    def test_hia_ir_against_signed_arithmetic_boundaries(self):
        count=0
        origins=list(range(6))+[0xffffffff,MASK]+[(1<<32)|n for n in range(6)]
        for maximum in author.MAX_BYTES.values():
            points=(0,1,7,513,maximum-1,maximum,maximum+1,MAX)
            for cursor in points:
                for eof in points:
                    offsets={x&MASK for x in (0,1,-1,MAX,1<<63,-cursor,-cursor-1,
                      maximum-cursor,maximum-cursor+1,-eof,-eof-1,
                      maximum-eof,maximum-eof+1,eof-1,eof,eof+1,maximum,maximum+1)}
                    for offset in sorted(offsets):
                        for origin in origins:
                            args=(offset,origin,cursor,eof,maximum)
                            self.assertEqual(interpret(self.pure,args),model.position(*args)&MASK,args)
                            count+=1
        RESULTS["full_width_boundary_vectors"]=count
    def test_hia_ir_exhaustive_small_signed_domain(self):
        count=0
        for maximum in range(4):
            for cursor in range(8):
                for eof in range(8):
                    for offset in range(-8,8):
                        for origin in range(6):
                            args=(offset&MASK,origin,cursor,eof,maximum)
                            self.assertEqual(interpret(self.pure,args),model.position(*args)&MASK,args)
                            count+=1
        self.assertEqual(count,24576)
        RESULTS["exhaustive_small_domain_vectors"]=count
    def test_selected_metadata_and_cursor_goldens(self):
        counts=Counter();names=set()
        for row in cases.selected_cases():
            self.assertNotIn(row["name"],names);names.add(row["name"])
            result,_,_=cases.check_case(row)
            counts["calls"]+=1;counts["refusals" if result>=1<<63 else "successes"]+=1
        self.assertEqual(counts["calls"],152)
        RESULTS["seek_goldens"]=dict(counts)
    def test_unchanged_regular_and_directory_models(self):
        count=0
        for row in cases.legacy_cases():
            self.assertEqual(model.expected(row),cases.previous_cases.check_case(row),row["name"])
            count+=1
        self.assertEqual(count,181)
        RESULTS["unchanged_regular_goldens"]=count
    def test_continuous_shared_cursor_lifecycles(self):
        flows=Counter();positions=Counter()
        for row in cases.lifecycle_traces():
            self.assertEqual(model.expected(row),(row["expected_return"],row["expected_context"],row["expected_output"]),row["name"])
            flows[row["flow"]]+=1
            if row["exported"]==model.DISPATCH and model.owner.get(row["context"])==8:
                positions["seek_calls"]+=1
        self.assertEqual(dict(flows),{"regular-seek-alias-reuse":25,"regular-seek-directory-memory-replacement":23})
        RESULTS["continuous_model_flows"]=dict(flows);RESULTS["continuous_model_seek_calls"]=positions["seek_calls"]
    def test_query_above_limit_and_noop_terminal_generation(self):
        fixture=cases.previous_cases.regular_image()
        row=cases.case("query",fixture,0,1,MAX,cursor=MAX,generation=MASK,image=b"")
        self.assertEqual(cases.check_case(row)[1],row["context"])
        row=cases.case("terminal-noop",fixture,7,0,7,cursor=7,generation=MASK)
        self.assertEqual(cases.check_case(row)[1],row["context"])
def main():
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(SeekSourceTests)
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    print(json.dumps(dict(status="PASS" if result.wasSuccessful() else "FAIL",tests=result.testsRun,
      failures=len(result.failures),errors=len(result.errors),results=RESULTS,
      new_compilers=0,new_native_calls=0,new_guests=0),sort_keys=True))
    if not result.wasSuccessful():raise SystemExit(1)
if __name__=="__main__":main()
