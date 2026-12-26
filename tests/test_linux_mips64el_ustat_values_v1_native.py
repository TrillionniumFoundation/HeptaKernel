#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied ustat numeric projection, actual MIPS N64/O32/N32 UAPI types."""
import argparse,base64,gzip,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_ustat_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips64el_ustat_values_v1 import author,NAME
LOCK=ROOT/'compatibility/linux-mips64el-ustat-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
def model(x,y,n):return struct.pack('<2Q16x',x,y) if n==32 else struct.pack('<2I12x',x&0xffffffff,y&0xffffffff)
def cprog(code,rows,abi,negative):
 lines=[]
 for i,(mode,x,y,n) in enumerate(rows):
  want=bytearray(model(x,y,n))
  if negative and i==0:want[0]^=1
  lines.append('{%d,%d,%dULL,%dULL,{%s}},'%(mode,n,x,y,','.join(map(str,want))))
 assert code.count('typedef int __kernel_daddr_t;')==1
 code=code.replace('typedef int __kernel_daddr_t;','#include <asm/posix_types.h>').replace('typedef struct { int val[2]; } __kernel_fsid_t;','')
 stat='\n_Static_assert(__BYTE_ORDER__==__ORDER_LITTLE_ENDIAN__ && sizeof(__kernel_daddr_t)==sizeof(long),"actual MIPS daddr");\n'
 if abi=='64':stat+='_Static_assert(sizeof(long)==8 && sizeof(struct ustat)==32 && __builtin_offsetof(struct ustat,f_tinode)==8 && __builtin_offsetof(struct ustat,f_fname)==16,"N64 native");\n'
 else:stat+='_Static_assert(sizeof(long)==4 && sizeof(struct ustat)==20 && __builtin_offsetof(struct ustat,f_tinode)==4 && __builtin_offsetof(struct ustat,f_fname)==8,"ILP32 physical type");\n'
 stat+='_Static_assert(sizeof(struct compat_ustat)==20 && __builtin_offsetof(struct compat_ustat,f_tinode)==4,"compat shape");\n'
 nr={'64':5058,'32':4001,'n32':6058}[abi]
 return code+stat+'''
struct row{unsigned mode,n;u64 x,y;unsigned char expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];memset(out,0xa7,56);original(r->mode,r->x,r->y,out+12);for(unsigned j=0;j<56;j++)if(out[j]!=(j<12||j>=12+r->n?0xa7:r->expected[j-12]))return 2;}return 0;}
'''+f'void _start(void){{int result=evaluate();register long v0 __asm__("$2")={nr};register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}}\n'
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','uapi-root','kconfig-root','mips-compat-header','build','compiler','mips-root','qemu-mips64el','qemu-mipsel','qemu-mipsn32el'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.mips_root.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';emu={"64":a.qemu_mips64el.resolve(),"32":a.qemu_mipsel.resolve(),"n32":a.qemu_mipsn32el.resolve()};l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and all(iv(a.uapi_root/p)==i for p,i in l['uapi_source'].items()) and all(iv(a.kconfig_root/p)==i for p,i in l['kconfig_source'].items()) and iv(a.mips_compat_header)==l['mips_compat_header'] and iv(gcc)==l['mips_gcc'] and all(iv(v)==l['qemu'][k] for k,v in emu.items())
 arch=a.mips_compat_header.read_text();assert '#include <asm-generic/compat.h>' in arch and not re.search(r'^#define\s+(compat_ino_t|compat_daddr_t)\b',arch,re.M)
 cfg=ROOT/l['config_archive'];assert iv(cfg)==l['config_archive_identity'];content=gzip.decompress(base64.b64decode(cfg.read_text()));assert all(core.ident(content)==i for i in l['configs'].values()) and b'\nCONFIG_64BIT=y\n' in content and b'\nCONFIG_ARCH_32BIT_USTAT_F_TINODE=y\n' not in content
 core.tool(c,l['compiler_sha256']);src=(ROOT/'src/linux_mips64el_ustat_values_v1.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_ustat_values_v1.hepta').read_bytes()
 on=['native_linux_ustat_x64_native_values_v1','native_linux_ustat_x64_compat_values_v1','native_linux_ustat_i386_native_values_v1'];pairs=[raw.native(d/('cold_'+n),c,src,[NAME]) for n in ('a','b')];priors=[raw.native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
 rng=random.Random(0x640020);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63,2**64-1,0x102030405060708);values=[(x,y) for x in edges for y in edges]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(256)]
 divergence=guards=0;sha=H.sha256()
 for x,y in values:
  wire=struct.pack('<2Q',x,y);want=model(x,y,32);sha.update(want)
  for pair,prior in zip(pairs,priors):
   assert raw.invoke(pair[0][NAME],wire,32)==(0,want)
   for n in on[1:]:assert raw.invoke(prior[0][n],wire,20)==(0,model(x,y,20))
  divergence+=int(raw.invoke(priors[0][0][on[0]],wire,32)!=(0,want))
 assert divergence>0
 for fs,*_ in pairs:
  for il,ol in ((0,32),(15,32),(17,32),(16,0),(16,31),(16,33)):assert raw.invoke(fs[NAME],bytes(16),32,il,ol)[0]==ERR;guards+=1
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));code=old.original(a.linux_root)
 for abi in ('64','32','n32'):
  rows=[(0,x,y,32 if abi=='64' else 20) for x,y in values]+[(1,x,y,20) for x,y in values]
  flags=['-mabi='+abi,'-march='+('mips32r2' if abi=='32' else 'mips64r2'),'-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str((a.uapi_root/'arch/mips/include/uapi').resolve()),'-I'+str((a.uapi_root/'include/uapi').resolve())]
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=abi+'_'+opt+('_negative' if neg else '');p=d/(label+'.c');exe=d/label;p.write_text(cprog(code,rows,abi,neg));core.run([gcc,'-'+opt,*flags,p,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'MIPS' in hdr and b'little endian' in hdr and (b'ELF64' in hdr if abi=='64' else b'ELF32' in hdr) and (b'abi2' in hdr if abi=='n32' else True)
   rc=S.run([str(emu[abi]),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 muts={}
 for label,x,y in [('wrong_free_high','_ = buffer.store(po,op4,v4)','_ = buffer.store(po,op4,z)'),('wrong_padding','_ = buffer.store(po,op16,z)','_ = buffer.store(po,op16,v0)')]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;fs,o,*_=raw.native(d/label,c,mut,[NAME]);wire=bytes(range(1,17));assert raw.invoke(fs[NAME],wire,32)!=(0,wire+bytes(16));muts[label]=o
 r={'status':'PASS','new_hia_exports':1,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_object':priors[0][1],'prior_provider':priors[0][2],'cases_per_provider':len(values),'actual_C_cases_per_profile':len(values)*2,'guards':guards,'actual_old_x64_native_width_divergence':divergence,'actual_configs_equal_64bit':l['configs'],'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'scope':'only supplied two copied numeric fields; N32 C type witness not native kernel route; no actual FS/device/identity/API operation','physical_mips':'HOLD; actual N64/O32/N32 little-endian C QEMU-user, native HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(values),'guards':guards,'old_width_difference':divergence}))
if __name__=='__main__':main()
