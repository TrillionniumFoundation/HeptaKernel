#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Offline, exact-file replay of the original copied extrema and finite proof tests."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from materialize_native_linux_sched_supplied_optin_bundle_v1 import bundle_files,check
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-win-minmax-optin-v1.json'
def sha(d):return hashlib.sha256(d).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    m=json.loads(MANIFEST.read_bytes());assert m['deployment'] is False;co=a.compiler.resolve();assert sha(co.read_bytes())==m['compiler_sha256']
    bundle=a.bundle.resolve();out=a.build.resolve();assert bundle!=out and bundle not in out.parents and out not in bundle.parents
    rows={r['bundle_path']:r for r in m['rows']};assert len(rows)==len(m['rows'])==25
    files=bundle_files(bundle);assert set(files)==set(rows)
    for k,f in files.items():check(rows[k],f.read_bytes())
    # Deliberately altered source rejected before any compile.
    hia='src/linux_sched_win_minmax_copy_v1.hepta'
    try:check(rows[hia],files[hia].read_bytes()+b'\n')
    except ValueError:pass
    else:raise AssertionError('changed HIA bytes accepted')
    out.mkdir(parents=True,exist_ok=True);assert not any(out.iterdir())
    testsets=[('copy',''),('serial','-serial'),('invariants','-invariants'),('uniform_lag','-uniform-lag'),('bounded_jitter','-bounded-jitter'),('epoch_alias','-epoch-alias')]
    tests=[]
    for name,tag in testsets:
        script=bundle/f'tests/test_linux_sched_win_minmax_{name}_v1_native.py';build=out/name
        cp=subprocess.run([sys.executable,'-E','-s','-B',str(script),'--compiler',str(co),'--build',str(build),'--original',str(bundle/'original')],cwd=out,capture_output=True,check=True,timeout=120)
        expected=(bundle/f'validation/native-linux-sched-win-minmax{tag}-v1-20261224/receipt.json').read_bytes()
        actual=(build/'receipt.json').read_bytes();assert expected==actual,name
        r=json.loads(actual);assert r['status']=='PASS' and r['live_scheduler_calls']==0 and not r['deployment'] and r['native_object_sha256']==m['native_object_sha256']
        (out/(name+'.stdout')).write_bytes(cp.stdout)
        tests.append(dict(test=name,exact_receipt_sha256=sha(actual),comparison_or_serial_steps=r.get('comparison_cases',r.get('serial_steps')),transcript_sha256=r['transcript_sha256']))
    # Source bundle remains exact after all historical entrypoints.
    assert bundle_files(bundle)==files
    for k,f in files.items():check(rows[k],f.read_bytes())
    report=dict(status='PASS',manifest_sha256=sha(MANIFEST.read_bytes()),source_paths=len(rows),one_distinct_hia_object=True,native_object_sha256=m['native_object_sha256'],
        exact_historical_receipts=len(tests),proof_and_differential_rows_with_overlap=sum(t['comparison_or_serial_steps'] for t in tests),tests=tests,changed_blob_rejected=True,
        actual_runtime_replacement_count=0,live_scheduler_calls=0,deployment=False)
    (out/'receipt.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
