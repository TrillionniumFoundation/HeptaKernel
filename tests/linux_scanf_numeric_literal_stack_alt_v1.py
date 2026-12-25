#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mutually exclusive standalone fixed literal value alternative, conservative HOLD kept."""
import argparse,json,re,tempfile,subprocess,sys,shutil,os
from pathlib import Path
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
from linux_ordinary_graph_builder_v3 import build_graph
from linux_string_move_native_v1 import native
import linux_scanf_numeric_literal_values_native_v1 as old
import linux_priority_arrays_stack_v1 as sm
HOST=ROOT/'tests/fixtures/linux_scanf_numeric_literal_stack_v1/consumer.c'
SRC=ROOT/'src/linux_scanf_numeric_literal_stack_alt_v1.hepta'
S='5a43cf2cd373c9facb65d06128b5d312c7ce9b66ffbb2b256ca129f0f37f48e4'
O='b9c229e304d9fa5373c438533c75cb3327340b2de9208a35a15a1efbb0353b4c'
BEFORE=ROOT/'validation/native-linux-scanf-numeric-literal-values-v1-20261224/report.json'
BEFORE_STACK=ROOT/'validation/native-linux-scanf-numeric-literal-stack-v1-20261224/report.json'
def hbuild(comp,d,mutated=False):
    src=SRC.read_bytes();assert sha(src)==S
    needle=b'  shorter:bool = compare.lt(prefix,rw)';assert src.count(needle)==1
    f,g=build_graph(comp,[dict(module=SRC.stem,source=src,source_sha256=S,object_sha256=O)],d,1,0,{SRC.stem:src.replace(needle,b'  shorter:bool = compare.gt(prefix,rw)')} if mutated else None)
    return f['native_linux_scanf_numeric_literal_values_v1'],g
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    reference=json.loads(BEFORE.read_text());stackbefore=json.loads(BEFORE_STACK.read_text());assert stackbefore['actual_pass']==0
    assert sha(Path(sm.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);out=d/'corpus.json'
        old.hbuild=hbuild;old.SOURCE=S;old.OBJ=O
        sys.argv=[str(Path(old.__file__)), '--compiler',str(a.compiler),'--report',str(out)]
        old.main();r=json.loads(out.read_text())
        for key in ('valid_rows','numeric_matches','original_C_comparisons','adapter_no_write_refusals','result_stream_sha256','original_exact_body_sha256','original_KUnit_whole_blob'):assert r[key]==reference[key],key
        dd=d/'h';dd.mkdir();_,g=hbuild(a.compiler,dd);lib=dd/'ordinary-lib.so'
        sm.NAMES={'native_linux_scanf_numeric_literal_values_v1'}
        static=sm.analyze(lib,len(re.findall(rb'^fn ',SRC.read_bytes(),re.M)))
        assert static['entries']['native_linux_scanf_numeric_literal_values_v1']['old_engineering_formula_bytes']==21880 and static['engineering_hold']==1
        exe=d/'guard';sm.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe)
        guards=[]
        for i in range(9):
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib),str(i)],capture_output=True,timeout=10)
            assert proc.returncode==0,(i,proc.returncode,proc.stderr)
            q=json.loads(proc.stdout);assert q=={'status':'PASS','case':i,'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2};guards.append(q)
        o=d/'old.o';o.write_bytes(native(a.compiler,(ROOT/'src/linux_scanf_numeric_literal_values_v1.hepta').read_bytes()))
        duplicate=subprocess.run(['ld','-shared',str(o),str(dd/(SRC.stem+'.o')),'-o',str(d/'bad.so')],capture_output=True)
        assert duplicate.returncode and b'multiple definition' in duplicate.stderr
        r.update(status='PASS_VALUE_AND_ACTUAL_STACK_HOLD_CONSERVATIVE',scope='same fixed five numeric literal modes, independent standalone constant radix/prefix/width/saturation/ctype projection only; old full ordinary graph unchanged; no arbitrary format, actual varargs, system or real kernel',old_full_receipt_sha256=sha(BEFORE.read_bytes()),old_stack_receipt_sha256=sha(BEFORE_STACK.read_bytes()),same_numeric_transcript=True,actual_guard=guards,actual_guard_calls=9,static=static,old_18_real_SIGSEGV_preserved=True,mutually_exclusive_duplicate_link_rejected=True,host_sha256=sha(HOST.read_bytes()),stack_decoder_sha256=sha(Path(sm.__file__).read_bytes()))
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(r,indent=2,sort_keys=True)+'\n')
        print(json.dumps({'same_numeric_transcript':True,'actual_guard_calls':9,'conservative_engineering':21880,'conservative':'HOLD'}))
if __name__=='__main__':main()
