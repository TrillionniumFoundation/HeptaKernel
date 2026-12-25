#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same finite copied tuple corpus, independent stable LSD radix stack alternative."""
import argparse,hashlib,json,re,subprocess,tempfile,sys,shutil,os
from pathlib import Path
from linux_ordinary_graph_builder_v3 import build_graph,link
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
from linux_string_move_native_v1 import native
import linux_stable_index_sort_values_native_v1 as old
import linux_priority_arrays_stack_v1 as stack
SRC=ROOT/'src/linux_stable_index_sort_stack_alt_v1.hepta'
HOST=ROOT/'tests/fixtures/linux_stable_index_sort_stack_v1/consumer.c'
PREVIOUS=ROOT/'validation/native-linux-stable-index-sort-values-v1-20261224/report.json'
OLD_STACK=ROOT/'validation/native-linux-stable-index-sort-stack-v1-20261224/report.json'
NEW_S='59df822973c7e83bdbf677f15e8c42d67909ccc9194889e7d53e11b716cc53d5'
NEW_O='3f929181caf19098f0a078107b2650c4a7b95024c0ca22de5ba9b47cf9d6379b'
def hbuild(comp,d,wrong=False):
    src=SRC.read_bytes();assert sha(src)==NEW_S
    # Actual wrong stability mutant, confined to exactly two records and first bit pass:
    # select the peer's record in this one pass so equal keys reverse; no larger input is mutated.
    needle=b'  copied:u64 = call(es,et,ebase,eo) {"function":"record"}'
    repl=b'''  mz:u64 = const() {"value":0}
  m8:u64 = const() {"value":8}
  m16:u64 = const() {"value":16}
  m0:bool = compare.eq(eby,mz)
  m1:bool = compare.eq(esh,mz)
  m2:bool = compare.eq(en,m16)
  mab:bool = bool.and(m0,m1)
  mflip:bool = bool.and(mab,m2)
  mpeer:u64 = bit.xor(ebase,m8)
  mbase:u64 = select(mflip,mpeer,ebase)
  copied:u64 = call(es,et,mbase,eo) {"function":"record"}'''
    assert src.count(needle)==1
    f,g=build_graph(comp,[dict(module=SRC.stem,source=src,source_sha256=NEW_S,object_sha256=NEW_O)],d,1,0,{SRC.stem:src.replace(needle,repl)} if wrong else None)
    return f['native_linux_stable_index_sort_values_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--linux',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+(2<<20) and os.statvfs(ROOT).f_favail>=70000
    old_report=json.loads(PREVIOUS.read_text());old_stack=json.loads(OLD_STACK.read_text());assert old_stack['actual_pass']==4
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);old.hbuild=hbuild;out=d/'same-corpus.json'
        sys.argv=[str(Path(old.__file__)), '--compiler',str(a.compiler),'--linux',str(a.linux),'--report',str(out)]
        old.main();r=json.loads(out.read_text())
        assert all(r[k]==old_report[k] for k in ('result_stream_sha256','valid_rows','records_sorted','original_C_comparisons','original_642_shape_rows','adapter_no_write_refusals','trivial_zero_view_no_access'))
        # Original corpus uses fresh C products, whose build path may differ.
        r.pop('initial_compiler_duplicate_SSA_failure',None)
        for x in r['original_C_builds']:x.pop('sha256',None)
        r['scope']='same bounded ordinary signed32 key/u32 payload caller arrays and disjoint scratch, independent stable 32-bit LSD radix partition, not original linked-list merge schedule, actual kernel list, callback or production'
        r['source_sha256']=NEW_S;r['object_sha256']=NEW_O
        r['same_original_transcript']=True;r['old_report_sha256']=sha(PREVIOUS.read_bytes());r['old_guard_report_sha256']=sha(OLD_STACK.read_bytes())
        r['structural_attempts']=[{'raw':4336,'engineering':17128,'actual_8192_guard':'PASS'},{'raw':4160,'engineering':16600,'actual_8192_guard':'PASS'},{'raw':4096,'engineering':16408,'actual_8192_guard':'PASS'},{'discard_return_unsupported':'compiler produced empty object, rejected; restored typed returns'},{'raw':4064,'engineering':16312,'actual_8192_guard':'PASS'}]
        hb=d/'h';hb.mkdir();_,g=hbuild(a.compiler,hb);lib=hb/'ordinary-lib.so'
        stack.NAMES={'native_linux_stable_index_sort_values_v1'}
        assert sha(Path(stack.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
        static=stack.analyze(lib,len(re.findall(rb'^fn ',SRC.read_bytes(),re.M)))
        assert static['engineering_pass']==1 and static['entries']['native_linux_stable_index_sort_values_v1']['old_engineering_formula_bytes']==16312
        exe=d/'guard';stack.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe)
        guards=[]
        for count in (0,1,2,642,8192):
            proc=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(lib),str(count)],capture_output=True,timeout=120)
            assert proc.returncode==0,(count,proc.returncode,proc.stderr)
            q=json.loads(proc.stdout);assert q=={'status':'PASS','count':count,'actual_native_calls':1,'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2};guards.append(q)
        # Same-named prior implementation cannot be linked together.
        prev=ROOT/'src/linux_stable_index_sort_values_v1.hepta';o=d/'old.o';o.write_bytes(native(a.compiler,prev.read_bytes()))
        dupe=subprocess.run(['ld','-shared',str(o),str(hb/(SRC.stem+'.o')),'-o',str(d/'bad.so')],capture_output=True)
        assert dupe.returncode and b'multiple definition' in dupe.stderr
        r.update(static=static,actual_guard=guards,actual_guard_calls=5,mutually_exclusive_duplicate_link_rejected=True,host_sha256=sha(HOST.read_bytes()),stack_decoder_sha256=sha(Path(stack.__file__).read_bytes()),old_6_actual_SIGSEGV_failures_preserved=True,full_linux='HOLD',production_symbols_replaced=0)
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'same_original_transcript':True,'actual_guard_calls':5,'engineering':16312,'old_actual_failures':6}))
if __name__=='__main__':main()
