#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact offline supplied copied closest-array multi-profile functional replay."""
import argparse,hashlib,json,subprocess,sys
from pathlib import Path
from materialize_native_linux_sched_supplied_optin_bundle_v1 import bundle_files,check
MANIFEST=Path(__file__).resolve().parents[1]/'compatibility/native-linux-sched-supplied-closest-index-optin-v1.json'
def sha(d):return hashlib.sha256(d).hexdigest()
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    m=json.loads(MANIFEST.read_bytes());assert not m['deployment'] and sha(a.compiler.read_bytes())==m['compiler_sha256'] and sha(a.qemu_i386.read_bytes())==m['qemu_i386_sha256']
    bundle=a.bundle.resolve();out=a.build.resolve();assert bundle!=out and bundle not in out.parents and out not in bundle.parents
    rows={r['bundle_path']:r for r in m['rows']};assert len(rows)==len(m['rows'])==25
    files=bundle_files(bundle);assert set(files)==set(rows)
    for k,f in files.items():check(rows[k],f.read_bytes())
    hia='src/linux_sched_supplied_closest_index_profiles_v4.hepta'
    try:check(rows[hia],files[hia].read_bytes()+b'\n')
    except ValueError:pass
    else:raise AssertionError('altered source accepted')
    out.mkdir(parents=True,exist_ok=True);assert not any(out.iterdir());tests=[]
    for v in (2,3,4):
        script=bundle/f'tests/test_linux_sched_supplied_closest_index_profiles_v{v}_native.py';build=out/f'v{v}'
        z=subprocess.run([sys.executable,'-E','-s','-B',str(script),'--compiler',str(a.compiler.resolve()),'--qemu-i386',str(a.qemu_i386.resolve()),'--original',str(bundle/'original'),'--build',str(build)],cwd=out,capture_output=True,check=True,timeout=120)
        (out/f'v{v}.stdout').write_bytes(z.stdout)
        expected=(bundle/f'validation/native-linux-sched-supplied-closest-index-profiles-v{v}-20261224/receipt.json').read_bytes();actual=(build/'receipt.json').read_bytes()
        assert expected==actual,v;r=json.loads(actual);assert r['status']=='PASS' and not r['deployment'] and r['live_scheduler_calls']==0
        tests.append(dict(version=v,exact_receipt_sha256=sha(actual),native_object_sha256=r['native_object_sha256'],comparison_rows=r['comparison_cases'],original_elf32_defined=r['original_ilp32_defined_cases'],transcript_sha256=r['transcript_sha256']))
    assert bundle_files(bundle)==files
    for k,f in files.items():check(rows[k],f.read_bytes())
    result=dict(status='PASS',scope='exact isolated functional ordinary supplied array profiles v2-v4, frozen v1 identity dependency, no physical i386 HIA or production',
      manifest_sha256=sha(MANIFEST.read_bytes()),source_paths=len(rows),historical_receipts_exact=len(tests),comparison_rows_with_overlap=sum(r['comparison_rows'] for r in tests),actual_original_i386_defined_rows_with_overlap=sum(r['original_elf32_defined'] for r in tests),
      tests=tests,changed_blob_rejected=True,benchmarks_replayed=False,native_kernel_replacements=0,live_scheduler_calls=0,deployment=False)
    (out/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
