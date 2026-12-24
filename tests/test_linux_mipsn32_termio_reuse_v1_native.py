#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual N32 original pure copied public record oracle for existing same LE wire HIA (zero new exports)."""
import argparse,hashlib as H,json,os,pathlib as P,random,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from test_linux_mips_termio_values_v1_native import native,invoke,model,code,cprog,ident,run,PROFILES,U64

def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--qemu-mipsn32el',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mipsn32el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-mipsn32-termio-reuse-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_existing_repository_inputs'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='572f2913d3295c63b14702ea463f8dc77e6d80239e27db1be4dc94442cfd7d86';source=(ROOT/'src/linux_mips_termio_values_v1.hepta').read_bytes();fs,o=native(a.build,a.compiler,source,'reused_existing_mips_termio');rng=random.Random(824788);rows=[]
 for m,(_,si,so,_) in enumerate(PROFILES):
  for b in (0,1,127,128,255):rows.append((m,bytes([b])*si))
  for k in range(si):
   for v in (128,255):d=bytearray(si);d[k]=v;rows.append((m,bytes(d)))
  for _ in range(256):rows.append((m,rng.randbytes(si)))
 digest=H.sha256();guards=0
 for m,x in rows:
  rc,v=invoke(fs[m],m,x);assert rc==0 and v==model(m,x);digest.update(v)
 for m,(_,si,so,_) in enumerate(PROFILES):
  for il,ol in [(0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)]:assert invoke(fs[m],m,bytes(si),il,ol)[0]==U64-21;guards+=1
 assert '__NR_Linux\t6000' in (a.linux_root/'arch/mips/include/uapi/asm/unistd.h').read_text() and '58\tn32\texit' in (a.linux_root/'arch/mips/kernel/syscalls/syscall_n32.tbl').read_text();c=code(a.linux_root);assert '_Static_assert(_MIPS_SIM==3&&sizeof(long)==8,"N64");' in c;c=c.replace('_Static_assert(_MIPS_SIM==3&&sizeof(long)==8,"N64");','_Static_assert(_MIPS_SIM==2&&sizeof(long)==4&&sizeof(void*)==4,"N32");');refs={};flags=['-mabi=n32','-march=mips64r2','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start']
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;v=cprog(c,rows,neg,False);v+='''\nvoid _start(void){int result=eval();register int v0 __asm__("$2")=6058;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}\n''';src.write_text(v);run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'MIPS' in hdr and b'abi2' in hdr and b'little endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'cases':len(rows),'guards':guards,'transcript_sha256':digest.hexdigest(),'native_reused':ident(o.read_bytes()),'new_hia_exports':0,'originals':refs,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'physical_n32':'HOLD; genuine target C ELF32 ABI2 QEMU-user, HIA x64 only','live_device':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
