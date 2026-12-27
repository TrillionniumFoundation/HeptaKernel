#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual BE wire composed from two pre-existing ordinary HIA providers; no new HIA code."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from test_linux_sparc32_rlimit_reuse_v1_native import original,ident,run,model,U64,U32,A
BAD=2**63

def linked(build,compiler,endian,rlimit,want):
 build.mkdir(parents=True,exist_ok=True);e=build/'endian.o';r=build/'rlimit.o'
 for o,source in ((e,endian),(r,rlimit)):
  o.write_bytes(run([compiler],input=source,env={'PATH':''}));assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip()
 assert ident(e.read_bytes())==want
 so=build/'provider.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,e,r]);d=C.CDLL(str(so));f={}
 for end in ('le','be'):
  for width in (32,64):
   g=getattr(d,f'native_linux_get_unaligned_{end}{width}_v1');g.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];g.restype=C.c_uint64;f[('get',end,width)]=g
   p=getattr(d,f'native_linux_put_unaligned_{end}{width}_v1');p.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];p.restype=C.c_uint64;f[('put',end,width)]=p
  g=getattr(d,f'native_linux_get_unaligned_{end}64_checked_v1');g.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];g.restype=C.c_uint64;f[('checked',end,64)]=g
 for m,k in enumerate(('native_to_rlim64','rlim64_to_native')):
  g=getattr(d,'native_linux_mips32_rlimit_'+k+'_values_v1');g.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];g.restype=C.c_uint64;f[('scalar',m)]=g
 exports=run(['nm','-D','--defined-only',so]).decode().splitlines();assert len(exports)==22 and '' not in exports
 return f,so,e,r

def compose(f,m,be,ol,wrong=False):
 """Host orchestration only: all integer read/write/sentinel operations actual native HIA."""
 wi,wo=(4,8) if m==0 else (8,4);si,so=wi*2,wo*2
 if len(be)!=si or ol!=so:return U64-21,b'\xa7'*max(0,ol)
 src=C.create_string_buffer(b'\x31'*13+be+b'\x54'*10);sp=C.addressof(src)+13;prior=bytes(src);normalized=C.create_string_buffer(b'\xa7'*(si+10));np=C.addressof(normalized)+3;mid=C.create_string_buffer(b'\xa7'*(so+10));mp=C.addressof(mid)+3;dest=C.create_string_buffer(b'\xa7'*(so+10));dp=C.addressof(dest)+3
 for i in (0,wi):
  if wi==8:assert f[('checked','be',64)](sp,si,i,np+i,8)==0
  else:
   value=f[('get','le' if wrong else 'be',32)](sp,si,i);assert value!=BAD;assert f[('put','le',32)](np,si,i,value)==0
 assert f[('scalar',m)](np,si,mp,so)==0
 for i in (0,wo):
  if wo==8:
   checked=C.create_string_buffer(8);assert f[('checked','le',64)](mp,so,i,checked,8)==0;value=f[('get','le',64)](checked,8,0) # validated width, 2^63 is a legitimate value
  else:value=f[('get','le',32)](mp,so,i);assert value!=BAD
  assert f[('put','be',wo*8)](dp,so,i,value)==0
 assert bytes(src)==prior
 for b,n in ((normalized,si),(mid,so),(dest,so)):assert bytes(b)[:3]==b'\xa7'*3 and bytes(b)[3+n:]==b'\xa7'*7+b'\0'
 return 0,bytes(dest)[3:3+so]

def cprog(c,rows,negative):
 fields=[]
 for i,(m,be,expected) in enumerate(rows):
  v=bytearray(expected)
  if negative and i==0:v[0]^=1
  fields.append('{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,be)),','.join(map(str,v))))
 return c+'\nstruct row{unsigned m,n;unsigned char in[16],out[16];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
static void copy_bytes(void*d,const void*s,unsigned n){unsigned char*a=d;const unsigned char*b=s;for(unsigned i=0;i<n;i++)a[i]=b[i];}
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[16];if(r->m){struct rlimit64 in;struct rlimit q;copy_bytes(&in,r->in,16);rlim64_to_rlim(&in,&q);copy_bytes(out,&q,8);}else{struct rlimit in;struct rlimit64 q;copy_bytes(&in,r->in,8);rlim_to_rlim64(&in,&q);copy_bytes(out,&q,16);}for(unsigned j=0;j<r->n;j++)if(out[j]!=r->out[j])return 2;}return 0;}
void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--sparc-root',type=P.Path,required=True);p.add_argument('--qemu-sparc',type=P.Path,required=True);p.add_argument('--endian-source',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc32-rlimit-be-link-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_existing_repository_inputs'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())['sha256']=='540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387';endian=a.endian_source.read_bytes();assert ident(endian)==lock['endian_provider']['source'];rlimit=(ROOT/'src/linux_mips32_rlimit_values_v1.hepta').read_bytes();providers=[linked(a.build/n,a.compiler,endian,rlimit,lock['endian_provider']['object']) for n in ('cold_a','cold_b')];assert all(providers[0][i].read_bytes()==providers[1][i].read_bytes() for i in (1,2,3));assert ident(providers[0][3].read_bytes())['sha256']=='0154d12a8d26e1a6b56407afec77c1d567aae53bf8f6859e49ffd9777f515942'
 rng=random.Random(738181);edge=(0,1,A-1,A,A+1,U32-1,U32,U32+1,2**63-1,2**63,U64);rows=[]
 for m in (0,1):
  valid=[x for x in edge if m or x<=U32];pairs=[(x,y) for x in valid for y in valid]+[(rng.getrandbits(64 if m else 32),rng.getrandbits(64 if m else 32)) for _ in range(512)]
  for x in pairs:rows.append((m,struct.pack('>QQ' if m else '>II',*x),struct.pack('>II' if m else '>QQ',*model(m,x))))
 digest=H.sha256();guards=0
 for m,be,expected in rows:
  for f,*_ in providers:assert compose(f,m,be,len(expected))==(0,expected)
  digest.update(expected)
 for f,*_ in providers:
  for m in (0,1):
   si,so=(8,16) if m==0 else (16,8)
   for il,ol in [(0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)]:assert compose(f,m,bytes(il),ol)==(U64-21,b'\xa7'*ol);guards+=1
  raw=C.create_string_buffer(bytes(8));out=C.create_string_buffer(b'\xa7'*8);assert f[('checked','be',64)](raw,7,0,out,8)==BAD and bytes(out)[:8]==b'\xa7'*8;assert f[('checked','le',64)](raw,8,0,out,7)==BAD and bytes(out)[:8]==b'\xa7'*8;assert f[('put','be',64)](out,8,1,1)==BAD and bytes(out)[:8]==b'\xa7'*8;guards+=3
  assert compose(f,0,struct.pack('>II',1,2),16,wrong=True)!=(0,struct.pack('>QQ',1,2))
 refs={};flags=['-m32','-mcpu=v8','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'cases_per_provider':len(rows),'providers':2,'guards':guards,'actual_wrong_endian_route_detected':True,'transcript_sha256':digest.hexdigest(),'provider':ident(providers[0][1].read_bytes()),'endian_object':ident(providers[0][2].read_bytes()),'rlimit_object':ident(providers[0][3].read_bytes()),'new_hia_exports':0,'originals':refs,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'physical_sparc32':'HOLD; real BE target C ELF32 QEMU-user only','actual_be_wire':'PASS composed existing x64 HIA value providers via ordinary host staging; not single native SPARC dispatch','live_rlimit':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'providers':2,'guards':guards,'new_exports':0}))
if __name__=='__main__':main()
