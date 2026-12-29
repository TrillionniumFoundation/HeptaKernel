#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Controls and exact two-cold-run check for the ordinary scalar replay."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
ROOT=Path(__file__).resolve().parents[1]
ENTRY=ROOT/'tools/replay_linux_blk_scalar_qualification_v8.py'
PIN='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
FILES=('blk-merge.c','blk-settings.c','bio.h','blk-integrity.h','blk_types.h','blkdev.h','log2.h','math.h','page.h','super_types.h','sizes.h','overflow.h','align.h','minmax.h','blk-mq.h','blk-core.c','errno-base.h','errno.h','blk-mq-tag.c','blk-stat.c','blk-iocost.c','div64.h','math64.h','blk-throttle.c','blk-throttle.h','Kconfig.hz','efi.c','efi.h','msdos.c','msdos_partition.h','unaligned.h','vdso_unaligned.h','x86_div64.h','linux_efi.h','uuid.h','blk.h','ldm.c','ibm.c','vtoc.h','hdreg.h','amiga.c','time64.h','blk-zoned.c','blkzoned.h','blk-rq-qos.c','blk-rq-qos.h','blk-wbt.c','linux_types.h')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def main():
    p=argparse.ArgumentParser()
    for name in ('compiler','original','cold-a','cold-b','output','div-u64-provider','div64-u64-provider','wide-provider'):
        p.add_argument('--'+name,required=True,type=Path)
    a=p.parse_args()
    cold_a=(a.cold_a/'receipt.json').read_bytes();cold_b=(a.cold_b/'receipt.json').read_bytes()
    assert cold_a==cold_b
    expected=(ROOT/'validation/native-linux-blk-full-replay-v8-20261224/receipt.json').read_bytes()
    assert cold_a==expected
    r=json.loads(cold_a);assert r['status']=='PASS' and r['completed_gates']==r['required_gates']==56
    closure=json.loads((a.cold_a/'closure-v8/receipt.json').read_text())
    assert closure['status']=='PASS' and len(closure['prelink_negative_controls'])==30
    assert len(closure['provider_missing_link_controls'])==6 and all(x['link_refused'] for x in closure['provider_missing_link_controls'])
    assert len([x for x in closure['prelink_negative_controls'] if x.startswith('same_exports_wrong_object:')])==10
    a.output.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=a.output.resolve()) as tmp:
        b=Path(tmp);wrongsource=b/'wrongsource';wrongsource.mkdir()
        for name in FILES:shutil.copyfile(a.original/name,wrongsource/name)
        altered=wrongsource/'blkdev.h';raw=altered.read_bytes();altered.write_bytes(raw+b'\n')
        wrongtool=b/'wrongtool';orig_tool=a.compiler.resolve().read_bytes();assert sha(orig_tool)==PIN
        # No execute permission is needed: hash mismatch must stop first.
        wrongtool.write_bytes(orig_tool[:-1]+bytes([orig_tool[-1]^1]))
        controls=[]
        wrongmath=b/'wrong-math';raw=a.div_u64_provider.read_bytes();wrongmath.write_bytes(raw+b'\n')
        altered_alias=wrongsource/'linux_efi.h';alias_raw=altered_alias.read_bytes()
        wrongalias=b/'wrongalias';wrongalias.mkdir()
        for name in FILES:shutil.copyfile(a.original/name,wrongalias/name)
        (wrongalias/'linux_efi.h').write_bytes(alias_raw+b'\n')
        wrongwide=b/'wrong-wide';raw=a.wide_provider.read_bytes();wrongwide.write_bytes(raw+b'\n')
        for label,comp,src,math1,wide,expected_reason in [
            ('altered_source',a.compiler.resolve(),wrongsource,a.div_u64_provider.resolve(),a.wide_provider.resolve(),'pinned upstream source identity differs: include/linux/blkdev.h'),
            ('altered_basename_alias_source',a.compiler.resolve(),wrongalias,a.div_u64_provider.resolve(),a.wide_provider.resolve(),'pinned upstream source identity differs: include/linux/efi.h'),
            ('altered_compiler',wrongtool,a.original.resolve(),a.div_u64_provider.resolve(),a.wide_provider.resolve(),'ordinary compiler identity differs'),
            ('altered_external_math_provider',a.compiler.resolve(),a.original.resolve(),wrongmath,a.wide_provider.resolve(),'canonical math provider source identity differs: div_u64'),
            ('altered_external_wide_provider',a.compiler.resolve(),a.original.resolve(),a.div_u64_provider.resolve(),wrongwide,'canonical math provider source identity differs: wide')]:
            dest=b/label
            q=subprocess.run([sys.executable,'-B',str(ENTRY),'--compiler',str(comp),'--original',str(src),'--build',str(dest),'--div-u64-provider',str(math1),'--div64-u64-provider',str(a.div64_u64_provider.resolve()),'--wide-provider',str(wide)],capture_output=True)
            assert q.returncode!=0 and expected_reason.encode() in q.stderr
            assert not dest.exists()
            controls.append({'name':label,'refused_before_any_build':True})
    out={'status':'PASS','two_cold_replay_receipts_identical':True,'cold_receipt_sha256':sha(cold_a),
         'exact_historical_gate_receipts_each_run':56,'source_tool_controls':controls,
         'provider_closure_negative_controls':closure['prelink_negative_controls'],
         'provider_missing_link_controls':closure['provider_missing_link_controls'],
         'provider_closure_receipt_sha256':sha((a.cold_a/'closure-v8/receipt.json').read_bytes()),
         'live_block_devices_accessed':0,'production_integration':False}
    (a.output/'controls.json').write_text(json.dumps(out,sort_keys=True,indent=2)+'\n')
    print(json.dumps(out,sort_keys=True))
if __name__=='__main__':main()
