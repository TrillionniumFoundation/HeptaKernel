#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Re-run pinned 14 pure math families from an exact separate full/sparse checkout."""
import argparse
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

MANIFEST=Path(__file__).resolve().parents[1]/'validation/native-linux-math-values-cold18-20261224'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'

def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--checkout',type=Path,required=True,help='exact remote baseline checkout')
    ap.add_argument('--compiler',type=Path,required=True)
    ap.add_argument('--build',type=Path,required=True)
    ap.add_argument('--workers',type=int,default=2)
    ap.add_argument('--verify-only',action='store_true')
    args=ap.parse_args()
    repo=args.checkout.resolve();compiler=args.compiler.resolve();build=args.build.resolve()
    paths=json.loads((MANIFEST/'paths.json').read_text())
    expected=json.loads((MANIFEST/'aggregate.json').read_text())
    assert 1<=args.workers<=4
    assert sha(compiler)==PIN
    head=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD'],text=True).strip()
    assert head==paths['remote_head']==expected['remote_head']
    for item in paths['paths']:
        p=repo/item['path']
        b=p.read_bytes()
        assert sha(p)==item['sha256']
        assert hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()==item['git_blob']
        oid=subprocess.check_output(['git','-C',str(repo),'rev-parse','HEAD:'+item['path']],text=True).strip()
        assert oid==item['git_blob']
    assert len(paths['paths'])==expected['exact_remote_blob_paths']
    print(f"Verified exact {len(paths['paths'])} remote blob identities at {head}",flush=True)
    if args.verify_only:return
    build.mkdir(parents=True,exist_ok=True)
    def execute(item):
        family=item['family'];test=repo/item['test'];reference=repo/item['receipt']
        out=build/family;out.mkdir(exist_ok=True)
        result=subprocess.run([sys.executable,str(test),'--compiler',str(compiler),'--build',str(out)],cwd=repo,capture_output=True,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
        (out/'stdout.log').write_bytes(result.stdout);(out/'stderr.log').write_bytes(result.stderr)
        receipt=out/'receipt.json'
        ok=result.returncode==0 and receipt.exists() and reference.exists() and receipt.read_bytes()==reference.read_bytes()
        row={'family':family,'test':item['test'],'exit':result.returncode,'receipt':item['receipt'],
             'receipt_sha256':sha(reference) if reference.exists() else None,
             'cold_receipt_sha256':sha(receipt) if receipt.exists() else None,'byte_identical_receipt':ok}
        print(json.dumps(row,sort_keys=True),flush=True)
        if not ok:print(result.stderr.decode(errors='replace')[:1000],flush=True)
        return row
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        results=list(pool.map(execute,expected['test_results']))
    summary={'remote_head':head,'compiler_sha256':PIN,'exact_remote_blob_paths':len(paths['paths']),
             'test_count':len(results),'all_receipts_byte_identical':all(r['byte_identical_receipt'] for r in results),
             'test_results':results,'production_integration':False}
    (build/'aggregate.json').write_text(json.dumps(summary,sort_keys=True,indent=2)+'\n')
    assert summary==expected
    print(f"PASS: {len(results)} byte-identical original receipts",flush=True)

if __name__=='__main__':main()
