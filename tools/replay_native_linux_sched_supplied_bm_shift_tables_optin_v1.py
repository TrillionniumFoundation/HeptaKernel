#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact offline replay of anonymous numeric shift-table preprocessing only."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from materialize_native_linux_sched_supplied_optin_bundle_v1 import bundle_files,check
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-bm-shift-tables-optin-v1.json'
def sha(d):return hashlib.sha256(d).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    m=json.loads(MANIFEST.read_bytes());assert not m['deployment'] and sha(a.compiler.read_bytes())==m['compiler_sha256'] and sha(a.qemu_i386.read_bytes())==m['qemu_i386_sha256']
    bundle=a.bundle.resolve();out=a.build.resolve();assert bundle!=out and bundle not in out.parents and out not in bundle.parents
    rows={r['bundle_path']:r for r in m['rows']};assert len(rows)==len(m['rows'])==20
    files=bundle_files(bundle);assert set(files)==set(rows)
    for k,f in files.items():check(rows[k],f.read_bytes())
    key='src/linux_ctype_v1.hepta'
    try:check(rows[key],files[key].read_bytes()+b'\n')
    except ValueError:pass
    else:raise AssertionError('changed provider accepted')
    out.mkdir(parents=True,exist_ok=True);assert not any(out.iterdir())
    script=bundle/'tests/test_linux_sched_supplied_bm_shift_tables_v1_native.py';build=out/'table'
    z=subprocess.run([sys.executable,'-E','-s','-B',str(script),'--compiler',str(a.compiler.resolve()),'--qemu-i386',str(a.qemu_i386.resolve()),'--original',str(bundle/'original'),'--provider-root',str(bundle),'--build',str(build)],cwd=out,capture_output=True,check=True,timeout=120)
    (out/'table.stdout').write_bytes(z.stdout);expected=(bundle/'validation/native-linux-sched-supplied-bm-shift-tables-v1-20261224/receipt.json').read_bytes();actual=(build/'receipt.json').read_bytes();assert expected==actual
    r=json.loads(actual);assert r['status']=='PASS' and not r['deployment'] and r['live_scheduler_calls']==0 and r['actual_matcher_calls']==0 and r['actual_textsearch_registry_calls']==0
    assert bundle_files(bundle)==files
    for k,f in files.items():check(rows[k],f.read_bytes())
    result=dict(status='PASS',scope='isolated exact anonymous pattern numeric table replay only; no matching input, filters, actual registry or production',
        manifest_sha256=sha(MANIFEST.read_bytes()),source_paths=len(rows),exact_historical_receipt_sha256=sha(actual),native_object_sha256=r['native_object_sha256'],comparison_rows=r['comparison_cases'],numeric_table_entries=r['numeric_table_entries'],transcript_sha256=r['transcript_sha256'],
        changed_provider_refused=True,actual_matcher_calls=0,actual_registry_calls=0,live_scheduler_calls=0,deployment=False)
    (out/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
