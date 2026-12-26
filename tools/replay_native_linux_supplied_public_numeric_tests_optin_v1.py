#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Clean source closure for three independent ordinary public numeric test subcases."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from materialize_native_linux_sched_supplied_optin_bundle_v1 import bundle_files,check
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-supplied-public-numeric-tests-optin-v1.json'
def sha(d):return hashlib.sha256(d).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    m=json.loads(MANIFEST.read_bytes());assert not m['deployment'] and sha(a.compiler.read_bytes())==m['compiler_sha256'] and sha(a.qemu_i386.read_bytes())==m['qemu_i386_sha256']
    bundle=a.bundle.resolve();out=a.build.resolve();assert bundle!=out and bundle not in out.parents and out not in bundle.parents
    rows={r['bundle_path']:r for r in m['rows']};assert len(rows)==len(m['rows'])==31
    files=bundle_files(bundle);assert set(files)==set(rows)
    for k,f in files.items():check(rows[k],f.read_bytes())
    hia='src/linux_integer_hash_copied_values_v1.hepta'
    try:check(rows[hia],files[hia].read_bytes()+b'\n')
    except ValueError:pass
    else:raise AssertionError('altered source accepted')
    out.mkdir(parents=True,exist_ok=True);assert not any(out.iterdir());tests=[]
    for name in ('integer-hash','shdi3','is-signed-type'):
        script=bundle/f'tests/test_linux_supplied_{name.replace("-","_")}_public_test_v1_native.py';build=out/name
        z=subprocess.run([sys.executable,'-E','-s','-B',str(script),'--compiler',str(a.compiler.resolve()),'--qemu-i386',str(a.qemu_i386.resolve()),'--source-bundle',str(bundle),'--build',str(build)],cwd=out,capture_output=True,check=True,timeout=120)
        (out/(name+'.stdout')).write_bytes(z.stdout)
        expected=(bundle/f'validation/native-linux-supplied-{name}-public-test-v1-20261224/receipt.json').read_bytes();actual=(build/'receipt.json').read_bytes();assert expected==actual,name
        r=json.loads(actual);assert r['status']=='PASS' and not r['deployment'] and r['live_scheduler_calls']==0
        tests.append(dict(name=name,exact_receipt_sha256=sha(actual),transcript_sha256=r['transcript_sha256'],comparison_counts={k:r[k] for k in ('comparison_cases','comparisons','numeric_original_cases','explicit_hia_type_probe_cases') if k in r}))
    assert bundle_files(bundle)==files
    for k,f in files.items():check(rows[k],f.read_bytes())
    result=dict(status='PASS',scope='exact clean source replay of three distinct original ordinary public numeric tests, existing providers and disposable typed probe; no actual kernel KUnit or pointer tests',
        manifest_sha256=sha(MANIFEST.read_bytes()),source_paths=len(rows),historical_receipts_exact=len(tests),tests=tests,changed_blob_rejected=True,
        kernel_or_toolchain_replacement_count=0,live_scheduler_calls=0,deployment=False)
    (out/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
