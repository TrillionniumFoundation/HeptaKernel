#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure supplied 2 numeric fields, actual original SPARC64 BE ustat layout."""
import argparse,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_ustat_values_v1_native as old
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc64_ustat_values_v1 import author,PROFILES
LOCK=ROOT/'compatibility/linux-sparc64-ustat-values-v1-source-lock.json';iv=lambda p:core.ident(p.read_bytes());ERR=(1<<64)-22
def model(p,x,y):
 if p[1]==32:return struct.pack('>I4xQ16x',x&0xffffffff,y)
 return struct.pack('>2I12x',x&0xffffffff,y&0xffffffff)
def cprog(code,rows,negative):
 lines=[]
 for i,(mode,p,x,y) in enumerate(rows):
  want=bytearray(model(p,x,y))
  if negative and i==0:want[0]^=1
  lines.append('{%d,%d,%dULL,%dULL,{%s}},'%(mode,len(want),x,y,','.join(map(str,want))))
 # Actual target's posix header provides daddr_t and fsid, not a guessed typedef.
 assert code.count('typedef int __kernel_daddr_t;')==1 and code.count('typedef struct { int val[2]; } __kernel_fsid_t;')==1
 code=code.replace('typedef int __kernel_daddr_t;','#include <asm/posix_types.h>').replace('typedef struct { int val[2]; } __kernel_fsid_t;','')
 return code+'''
_Static_assert(sizeof(long)==8 && __BITS_PER_LONG==64 && __BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"SPARC64 ABI");
_Static_assert(sizeof(__kernel_daddr_t)==4 && sizeof(struct ustat)==32 && sizeof(struct compat_ustat)==20,"unaltered target UAPI daddr width, native and compat sizes");
_Static_assert(__builtin_offsetof(struct ustat,f_tinode)==8 && __builtin_offsetof(struct ustat,f_fname)==16 && __builtin_offsetof(struct ustat,f_fpack)==22,"native layout");
_Static_assert(__builtin_offsetof(struct compat_ustat,f_tinode)==4 && __builtin_offsetof(struct compat_ustat,f_fname)==8 && __builtin_offsetof(struct compat_ustat,f_fpack)==14,"compat layout");
struct row{unsigned mode,n;u64 x,y;unsigned char expected[32];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[56];memset(out,0xa7,56);original(r->mode,r->x,r->y,out+12);for(unsigned j=0;j<56;j++)if(out[j]!=(j<12||j>=12+r->n?0xa7:r->expected[j-12]))return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','uapi-root','config-root','sparc-compat-header','build','compiler','sparc-root','qemu-sparc64'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=False);c=a.compiler.resolve();root=a.sparc_root.resolve();qemu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';l=json.loads(LOCK.read_text())
 assert all(iv(ROOT/p)==i for p,i in l['inputs'].items()) and all(iv(a.linux_root/p)==i for p,i in l['source'].items()) and all(iv(a.uapi_root/p)==i for p,i in l['uapi_source'].items()) and all(iv(a.config_root/p)==i for p,i in l['configs'].items()) and iv(a.sparc_compat_header)==l['sparc_compat_header'] and iv(qemu)==l['qemu'] and iv(gcc)==l['sparc_gcc']
 for p in l['configs']:
  txt=(a.config_root/p).read_text();assert '\nCONFIG_64BIT=y\n' in txt and '\nCONFIG_ARCH_32BIT_USTAT_F_TINODE=y\n' not in txt
 arch=a.sparc_compat_header.read_text()
 assert '#include <asm-generic/compat.h>' in arch and not re.search(r'^#define\s+(compat_ino_t|compat_daddr_t)\b',arch,re.M)
 core.tool(c,l['compiler_sha256']);src=(ROOT/'src/linux_sparc64_ustat_values_v1.hepta').read_bytes();assert src==author().encode();oldsrc=(ROOT/'src/linux_ustat_values_v1.hepta').read_bytes()
 names=['native_linux_ustat_'+p[0]+'_values_v1' for p in PROFILES];on=['native_linux_ustat_x64_native_values_v1','native_linux_ustat_x64_compat_values_v1','native_linux_ustat_s390x_native_values_v1']
 pairs=[raw.native(d/('cold_'+n),c,src,names) for n in ('a','b')];priors=[raw.native(d/('prior_'+n),c,oldsrc,on,l['prior_object']) for n in ('a','b')];assert pairs[0][1:3]==pairs[1][1:3] and priors[0][1:3]==priors[1][1:3]
 rng=random.Random(0x320020);edges=(0,1,2**31-1,2**31,2**32-1,2**32,2**32+1,2**63,2**64-1,0x102030405060708);values=[(x,y) for x in edges for y in edges]+[(rng.getrandbits(64),rng.getrandbits(64)) for _ in range(256)]
 rows=[];guards=divergence=0;sha=H.sha256()
 for mode,p in enumerate(PROFILES):
  n=p[1];name=names[mode]
  for x,y in values:
   wire=struct.pack('<2Q',x,y);want=model(p,x,y);sha.update(want)
   for pair,prior in zip(pairs,priors):
    assert raw.invoke(pair[0][name],wire,n)==(0,want)
    rc,o=raw.invoke(prior[0][on[mode]],wire,n);assert rc==0
    if mode:assert struct.pack('>2I12x',*struct.unpack('<2I12x',o))==want
    else:assert struct.pack('>I4xQ16x',*struct.unpack('<I4xQ16x',o))==want
   if mode:
    rc,other=raw.invoke(priors[0][0][on[2]],wire,20);assert rc==0
    divergence+=int(other!=want)
   rows.append((mode,p,x,y))
  for fs,*_ in pairs:
   for il,ol in ((0,n),(15,n),(17,n),(16,0),(16,n-1),(16,n+1)):
    assert raw.invoke(fs[name],bytes(16),n,il,ol)[0]==ERR;guards+=1
 assert divergence>0
 refs={};env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start','-nostdinc','-I'+str((a.uapi_root/'arch/sparc/include/uapi').resolve()),'-I'+str((a.uapi_root/'include/uapi').resolve())];code=old.original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');o=d/(label+'.o');exe=d/label;p.write_text(cprog(code,rows,neg));core.run([gcc,'-'+opt,*flags,'-c',p,'-o',o],env=env);core.run([gcc,*flags,o,'-o',exe],env=env);hdr=core.run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(qemu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':iv(p),'elf':iv(exe),'rc':rc}
 muts={}
 for label,x,y,mode,xy in [('wrong_endian','shift0:u64 = const() {"value":24}','shift0:u64 = const() {"value":0}',0,(0x01020304,1)),('wrong_padding','empty:u8 = const() {"value":0}','empty:u8 = const() {"value":1}',0,(1,2)),('wrong_native_high','shift8:u64 = const() {"value":56}','shift8:u64 = const() {"value":0}',0,(1,0x0102030405060708))]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;fs,o,*_=raw.native(d/label,c,mut,names);assert raw.invoke(fs[names[mode]],struct.pack('<2Q',*xy),PROFILES[mode][1])!=(0,model(PROFILES[mode],*xy));muts[label]=o
 r={'status':'PASS','new_hia_exports':2,'source_lock':iv(LOCK),'object':pairs[0][1],'provider':pairs[0][2],'prior_object':priors[0][1],'prior_provider':priors[0][2],'cases_per_provider':len(rows),'guards':guards,'actual_s390_saturation_divergence':divergence,'actual_configs':len(l['configs']),'mutants':muts,'originals':refs,'transcript_sha256':sha.hexdigest(),'physical_sparc64':'HOLD; original C SPARC64 BE QEMU-user, HIA x64','scope':'supplied two numeric fields only; no actual filesystem/device/identity/API operations'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'s390_divergence':divergence}))
if __name__=='__main__':main()
