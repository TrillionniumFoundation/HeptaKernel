#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Single larger ordinary host stack diagnostic; explicitly not acceptance."""
import argparse,json,re,subprocess
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run
from test_linux_sched_supplied_word_vector_shift_stack_v1 import ROOT,HOST,N
PRIOR=ROOT/'validation/native-linux-sched-supplied-word-vector-shift-stack-v1-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--historical-build',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    prev=a.historical_build.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir());r=json.loads(PRIOR.read_text())
    assert r['status']=='HOLD' and all(x['actual_guard']['exit']==-11 and not x['old_engineering_gate_pass'] for x in r['results'])
    source=HOST.read_bytes();assert sha(source)==r['guard_source_sha256'];rows=(prev/'rows.h').read_bytes();assert sha(rows)==r['guard_rows_sha256']
    # Exact diagnostic-only change of all stack size literals. Reserve/input
    # guard geometry and row values are unchanged; never overwrite old guard.
    assert source.count(b'16384')>0
    diagnostic=source.replace(b'16384',b'65536');assert diagnostic.replace(b'65536',b'16384')==source
    cp=b/'diagnostic.c';cp.write_bytes(diagnostic);(b/'rows.h').write_bytes(rows);out=[]
    for old in r['results']:
        k=old['order'];so=prev/f'native-{k}.so';raw=so.read_bytes();assert sha(raw)==old['library_sha256'];dst=b/so.name;dst.write_bytes(raw)
        exe=b/f'diagnostic-{k}';run(['gcc','-O2','-pthread','-Wall','-Wextra','-I'+str(b),cp,'-L'+str(b),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+dst.name,'-o',exe]);assert re.search(rb'\bU native_'+N.encode()+rb'$',run(['nm','-D',exe]),re.M)
        proc=subprocess.run([str(exe)],capture_output=True,timeout=30)
        if proc.returncode:g={'status':'DIAGNOSTIC_HOLD','exit':proc.returncode,'stderr':proc.stderr.decode(errors='replace')}
        else:
            g=json.loads(proc.stdout);assert g['status']=='PASS' and g['stack_bytes']==65536 and g['caller_reserve_bytes']==4096 and g['read_only_input_bytes']==4096 and g['stack_guard_faults']==2 and g['input_guard_faults']==2 and g['read_only_input_write_faults']==1
        out.append(dict(order=k,diagnostic=g,old_original_16KiB_guard=old['actual_guard'],old_engineering_gate=old['old_engineering_gate_pass'],library_sha256=sha(raw),consumer_sha256=sha(exe.read_bytes())))
    rec=dict(status='HOLD',non_acceptance_diagnostic=True,scope='same exact original anonymous numerical arithmetic graph, larger host stack as one diagnostic only; no actual bitmap/resource or live state',historical_guard_receipt_sha256=sha(PRIOR.read_bytes()),original_guard_source_sha256=sha(source),diagnostic_source_sha256=sha(diagnostic),different_stack_size_literals=source.count(b'16384'),diagnostic_rows_sha256=sha(rows),observed_size_sensitivity=all(x['diagnostic']['status']=='PASS' for x in out),precise_fault_address_or_root_cause_established=False,unchanged_original_16KiB_gate_pass=False,results=out,new_original_C_rows=0,live_kernel_calls=0,deployment=False)
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
