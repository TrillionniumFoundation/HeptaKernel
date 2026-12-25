#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary copied stable tuple array: unchanged independent stack gate and host guards."""
import argparse,hashlib,json,re,subprocess,tempfile,shutil
from pathlib import Path
from linux_ordinary_graph_builder_v3 import build_graph,link
import linux_priority_arrays_stack_v1 as sm
ROOT=Path(__file__).resolve().parents[1]
LOCK=ROOT/'compatibility/native-linux-stable-index-sort-values-v1-linux-source-lock.json'
HOST=ROOT/'tests/fixtures/linux_stable_index_sort_stack_v1/consumer.c'
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());assert sha(a.compiler.read_bytes())==lock['compiler_sha256']
    assert sha(Path(sm.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
    rows=[dict(r,source=(ROOT/'src'/(r['module']+'.hepta')).read_bytes()) for r in lock['native_modules']]
    sm.NAMES={e for r in rows for e in r['exports']}
    n=sum(len(re.findall(rb'^fn ',r['source'],re.M)) for r in rows)-len(sm.NAMES)
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        _,graph=build_graph(a.compiler,rows,d,26,3)
        objs=[d/(r['module']+'.o') for r in rows]
        libs=[d/'ordinary-lib.so',link(d,objs[::-1],'ordinary-reverse.so')]
        exe=d/'consumer'
        sm.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe)
        rs=[]
        for order,lib in zip(('forward','reverse'),libs):
            try: static=sm.analyze(lib,n)
            except (AssertionError,ValueError,IndexError,RuntimeError) as e: static={'status':'STATIC_ANALYSIS_HOLD','reason':str(e)}
            guards=[]
            for cnt in (0,1,2,642,8192):
                proc=subprocess.run(['sh','-c','ulimit -c 0; exec "$@"','guard',str(exe),str(lib),str(cnt)],capture_output=True,timeout=120)
                if proc.returncode:
                    guards.append({'count':cnt,'status':'ACTUAL_GUARD_HOLD','returncode':proc.returncode,'stderr_sha256':sha(proc.stderr)})
                else:
                    g=json.loads(proc.stdout);assert g=={'status':'PASS','count':cnt,'actual_native_calls':1,'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2};guards.append(g)
            rs.append({'order':order,'library_sha256':sha(lib.read_bytes()),'static':static,'guards':guards})
        q={'status':'ORDINARY_HOST_GUARD_RESULTS','scope':'literal caller-owned signed32 key and opaque u32 tuple arrays only; no kernel stack or list pointer','source_lock_sha256':sha(LOCK.read_bytes()),'compiler_sha256':lock['compiler_sha256'],'unchanged_decoder_sha256':sha(Path(sm.__file__).read_bytes()),'host_sha256':sha(HOST.read_bytes()),'graph':graph,'results':rs,'actual_pass':sum(g['status']=='PASS' for r in rs for g in r['guards']),'production':'HOLD'}
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n')
        print(json.dumps({'actual_pass':q['actual_pass'],'static':[{k:r['static'].get(k) for k in ('status','reason','engineering_hold')} for r in rs]}))
if __name__=='__main__':main()
