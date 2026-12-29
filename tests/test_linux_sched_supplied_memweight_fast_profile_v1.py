#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original generic hweight fast-multiplier branch; ordinary values alone."""
import argparse,json,struct
from pathlib import Path
from test_linux_sched_supplied_memweight_v1_native import ccode,rows,LOCK
from test_linux_sched_nice_values_v1_native import sha,blob,run
def main():
    p=argparse.ArgumentParser();p.add_argument('--qemu-i386',type=Path,required=True);p.add_argument('--source-bundle',type=Path,required=True);p.add_argument('--historical-receipt',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    lock=json.loads(LOCK.read_text());root=a.source_bundle.resolve();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not list(b.iterdir())
    q=a.qemu_i386.resolve();assert sha(q.read_bytes())==lock['qemu_i386_sha256']
    for n,d in lock['paths'].items():
        x=(root/n).read_bytes();assert (len(x),sha(x),blob(x))==(d['bytes'],d['sha256'],d['blob'])
    prior=a.historical_receipt.read_bytes();assert sha(prior)=='b9dcc862044d26e4820a1c5b68683970e5fbf49bd9f08d26a2372a304aa4ea86';r=json.loads(prior);rs=rows()
    cp=b/'original.c';cp.write_text(ccode(root,rs));out={}
    for w in (32,64):
        target=['-m32','-ffreestanding','-fno-builtin','-fno-pie','-no-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'] if w==32 else ['-m64','-fno-builtin']
        for label,opt,flags in [('O0','O0',[]),('O2','O2',[]),('UB','O1',['-fsanitize=undefined','-fsanitize-undefined-trap-on-error'])]:
            elf=b/f'original-fast-{w}-{label}.elf'
            run(['gcc',*target,'-'+opt,'-fno-strict-aliasing','-DCONFIG_ARCH_HAS_FAST_MULTIPLIER=1',*flags,cp,'-o',elf]);hdr=run(['readelf','-Wh',elf]);assert (b'ELF32' in hdr and b'Intel 80386' in hdr) if w==32 else (b'ELF64' in hdr and b'Advanced Micro Devices X86-64' in hdr)
            raw=run([q,elf] if w==32 else [elf]);assert len(raw)==4*len(rs) and sha(raw)==r['transcript_sha256']
            out[f'{w}-{label}']={'cases':len(rs),'elf_sha256':sha(elf.read_bytes()),'output_sha256':sha(raw)}
    rec={'status':'PASS','scope':'anonymous supplied byte values, original generic multiplier configuration only','new_original_C_profile_calls':6*len(rs),'repeated_input_rows':len(rs),'new_native_calls':0,'profiles':out,'prior_receipt_sha256':sha(prior),'transcript_sha256':r['transcript_sha256'],'live_kernel_calls':0,'deployment':False}
    (b/'receipt.json').write_text(json.dumps(rec,indent=2,sort_keys=True)+'\n');print(json.dumps(rec,sort_keys=True))
if __name__=='__main__':main()
