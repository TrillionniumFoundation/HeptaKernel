#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Replay entire original bounded read and C-string corpora for one sequential NUL unroll."""
from linux_string_native_v1 import ROOT,sha,run,COMPILER_SHA
import linux_string_native_v1 as bounded
import linux_string_cstr_native_v1 as cstr
from linux_ordinary_graph_builder_v3 import build_graph
import linux_priority_arrays_stack_v1 as stack
import argparse,sys,json,tempfile,subprocess,re,os,shutil,contextlib,io
from pathlib import Path
PINS=[('linux_string_nul_scan_unrolled_v1','2cb3ed9b60d90c449c0ef5893ce3f81346e365a38b56a985c41fda6039722c40','3138ab2e27d11ef66b7d576dcb4ef2cc2b4160a73e6f05f60a77de4c10eb9cf4','report.json','5f3fb09603e87a8575c6d2743ea029681143d7ffe971a5e95ad7029fecd596d6'),('linux_string_cstr_nul_scan_unrolled_v1','dac7f3a842d7ed480e6742c18e499798da7d70c41f16ced626e07c6e69a299b6','a4d18d7ea69d0ec2b662d0271bbcb8e0471dee334a83796a224e03c04126734b','report-cstr.json','59877fa145fe535f5edb0e6c4b2953a7793b967cbd861ebc4138c3597832f9ba')]
PROBE=b'''hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf
exports(probe_word)
fn probe_word(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  n:usize = buffer.len(input)
  eight:usize = const() {"value":8}
  ok:bool = compare.ge(n,eight)
  branch ok read(input) refuse()
block read(r_input:readbuf)
  at:usize = const() {"value":0}
  v:u64 = buffer.load(r_input,at)
  ret(v)
block refuse()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMPILER_SHA and shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+8*(1<<20) and os.statvfs(ROOT).f_favail>=70000
    proc=subprocess.run([str(comp)],input=PROBE,env={'PATH':''},capture_output=True);assert proc.returncode==2 and not proc.stdout
    run(sys.executable,ROOT/'tools/author_linux_string_nul_scan_unrolled_v1.py','--check')
    results=[];roster=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for mod,(m,s,o,oldfile,oldsha) in zip((bounded,cstr),PINS):
            source=ROOT/'src'/(m+'.hepta');assert sha(source.read_bytes())==s
            q=ROOT/'validation/native-linux-string-v1-20261224'/oldfile;assert sha(q.read_bytes())==oldsha;old=json.loads(q.read_text())
            mod.SOURCE=source;report=d/(m+'.json');sys.argv=[sys.argv[0],'--compiler',str(comp),'--report',str(report)]
            with contextlib.redirect_stdout(io.StringIO()):mod.main()
            got=json.loads(report.read_text());assert got['source_sha256']==s and got['build']['object_sha256']==o
            for k in ('valid_rows','valid_rows_by_export','original_c_comparisons','result_stream_sha256','compiled_mutant_rejected','original_function_extraction_sha256'):assert got[k]==old[k],(m,k)
            for k in ('invalid_guard_rows','overlapping_read_view_rows','zero_extent_inaccessible_pointer_rows','invalid_missing_nul_rows'):
                if k in old:assert got[k]==old[k]
            results.append(dict(module=m,prior_receipt_sha256=oldsha,original_tests=got))
            roster.append(dict(module=m,source=source.read_bytes(),source_sha256=s,object_sha256=o))
        orders=[];fixture=ROOT/'tests/fixtures/linux_string_nul_scan_unrolled_v1/guard.c'
        guard=d/'guard';run('cc','-O2','-pthread',str(fixture),'-ldl','-o',str(guard))
        stack.NAMES={n for r in roster for n in re.search(rb'^exports\((.*?)\)',r['source'],re.M)[1].decode().split(',')}
        for order,rr in [('forward',roster),('reverse',roster[::-1])]:
            (d/order).mkdir();_,g=build_graph(comp,rr,d/order,8,0);so=d/order/'ordinary-lib.so'
            try:st=stack.analyze(so,sum(len(re.findall(rb'^fn ',r['source'],re.M)) for r in roster))
            except AssertionError as e:st=dict(status='HOLD_STRICT_DECODER_REFUSAL',reason=str(e))
            proc=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(guard),str(so)],capture_output=True,timeout=10)
            observed=json.loads(proc.stdout) if proc.returncode==0 else dict(status='HOLD_ACTUAL_GUARD_FAILURE',exit=proc.returncode,stderr=proc.stderr.decode(errors='replace')[-500:])
            if proc.returncode==0:assert observed=={'status':'PASS','actual_calls':37,'stack_bytes':16384,'reserve_bytes':4096,'guard_faults':3}
            # No new source replications into main, exact old scope only.
            orders.append(dict(order=order,graph=g,static_stack=st,actual_guard=observed))
    report=dict(status='PASS_VALUE_SCOPE',source_objects=PINS,compiler_sha256=COMPILER_SHA,wide_read_probe={'source_sha256':sha(PROBE),'compiler_exit':2,'object_bytes':0,'scope':'Rejected one bounded u64 buffer.load probe; implementation remains byte loads only, no compiler changes.'},old_complete_semantic_replay=results,actual_original_C_calls=sum(x['original_tests']['original_c_comparisons'] for x in results),native_actual_valid_rows=sum(x['original_tests']['valid_rows'] for x in results),guard_source_sha256=sha(fixture.read_bytes()),actual_link_orders=orders,scope='One same-ABI per ordinary bounded read and C-string module. Specialized NUL scan four sequential byte loads per loop with explicit real range check and first NUL returns before subsequent load; original bounded strnlen count/extent rule and missing NUL contract unchanged, nonzero search uses original unchanged scan. Exact original old semantic corpora and actual host guards. No real memory region/system/kernel, no new original function or unique export.',full_linux='HOLD')
    a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(report['native_actual_valid_rows'],report['actual_original_C_calls'])
if __name__=='__main__':main()
