#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Verify an externally materialized fixed GitHub snapshot, then cold replay."""
import argparse,hashlib,json,os,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
REC='validation/native-linux-sched-supplied-size-formulas-remote-v1-20261224/receipt.json'
ORIG='validation/native-linux-sched-supplied-size-formulas-v1-20261224/receipt.json'
def main():
    p=argparse.ArgumentParser()
    for n in ('snapshot','compiler','qemu-i386','source-bundle','build'):p.add_argument('--'+n,type=Path,required=True)
    a=p.parse_args();r=json.loads((ROOT/REC).read_text());s=a.snapshot.resolve()
    for item in r['remote_materials']:
        b=(s/item['path']).read_bytes()
        assert (len(b),hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest(),hashlib.sha256(b).hexdigest())==(item['bytes'],item['blob'],item['sha256']),item['path']
    subprocess.run([sys.executable,str(s/'tests/test_linux_sched_supplied_size_formulas_v1_native.py'),'--compiler',str(a.compiler.resolve()),'--qemu-i386',str(a.qemu_i386.resolve()),'--source-bundle',str(a.source_bundle.resolve()),'--build',str(a.build.resolve())],check=True,env={**os.environ,'PYTHONDONTWRITEBYTECODE':'1'})
    old=(s/ORIG).read_bytes();new=(a.build/'receipt.json').read_bytes();assert old==new and hashlib.sha256(new).hexdigest()==r['replayed_receipt_sha256']
    print('Verified fixed remote snapshot; replayed receipt byte-identical; no new unique rows.')
if __name__=='__main__':main()
