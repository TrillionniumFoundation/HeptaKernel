#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual SPARC32 BE original copied loads + memory scale composition."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S
from test_linux_sparc32_sysinfo_be_link_v1_native import model as scale_model,compose as scale_compose
from test_linux_sysinfo32_values_v1_native import ROOT,ident,run,code,U32
from test_linux_sysinfo_loads_values_v1_native import original as load_original
ERR=2**64-22
BAD=2**63
def linked(d,compiler,lock,endian):
 d.mkdir(parents=True,exist_ok=True)
 objects={}
 for name,source,want in (('scale',(ROOT/'src/linux_sysinfo32_values_v1.hepta').read_bytes(),lock['sysinfo_object']),('avenrun',(ROOT/'src/linux_sysinfo_avenrun_ilp32_values_v1.hepta').read_bytes(),lock['avenrun_object']),('endian',endian,lock['endian_provider']['object'])):
  o=d/(name+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));assert ident(o.read_bytes())==want and not run(['nm','-u',o]).strip();objects[name]=ident(o.read_bytes())
 so=d/'provider.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[d/(n+'.o') for n in objects]])
 assert len(run(['nm','-D','--defined-only',so]).splitlines())==22
 lib=C.CDLL(str(so));fs={}
 for end in ('le','be'):
  fn=getattr(lib,f'native_linux_get_unaligned_{end}32_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];fn.restype=C.c_uint64;fs['get',end]=fn
  fn=getattr(lib,f'native_linux_put_unaligned_{end}32_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];fn.restype=C.c_uint64;fs['put',end]=fn
 for n,symbol in (('scale','native_linux_sysinfo32_scale_values_v1'),('avenrun','native_linux_sysinfo_avenrun_ilp32_values_v1')):
  fn=getattr(lib,symbol);fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64;fs[n]=fn
 return fs,ident(so.read_bytes()),objects
def model(loads,raw):
 x=bytearray(raw)
 for i,v in enumerate(loads):struct.pack_into('>I',x,4+4*i,(v<<5)&U32)
 return scale_model(bytes(x))
def compose(f,loads,raw,ol,wrong=False):
 if len(loads)!=3 or len(raw)!=64 or ol!=64:return ERR,b'\xa7'*ol
 # Stage the supplied 5 LE words; both original numeric operations and byte
 # order writes below execute in the actual linked native provider.
 rawav=struct.pack('<5I',*loads,0,5);inp=C.create_string_buffer(b'q'*7+rawav+b'c'*9)
 out=C.create_string_buffer(b'\xa7'*28);field=C.create_string_buffer(b'q'*7+raw+b'c'*9)
 assert f['avenrun'](C.addressof(inp)+7,20,C.addressof(out)+7,12)==0
 for i in range(3):
  value=f['get','be' if wrong else 'le'](C.addressof(out)+7,12,i*4)
  assert value!=BAD and f['put','be'](C.addressof(field)+7,64,4+4*i,value)==0
 assert bytes(inp)[7:27]==rawav and bytes(out)[:7]==b'\xa7'*7 and bytes(out)[19:]==b'\xa7'*9+b'\0'
 assert bytes(field)[:7]==b'q'*7 and bytes(field)[71:]==b'c'*9+b'\0'
 return scale_compose(f,bytes(field)[7:71],ol)

def cprog(linux,rows,negative):
 # Exact two independent original functions with a supplied fixture avenrun.
 c=code(linux)+'\n'+load_original(linux)
 lines=[]
 for i,(loads,raw) in enumerate(rows):
  want=bytearray(model(loads,raw))
  if negative and i==0:want[4]^=1
  lines.append('{{%s},{%s},{%s}},'%(','.join(str(v)+'UL' for v in loads),','.join(map(str,raw)),','.join(map(str,want))))
 return c+'''
struct row{unsigned long load[3];unsigned char input[64],output[64];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;memcpy(&x,rows[i].input,64);for(unsigned j=0;j<3;j++)avenrun[j]=rows[i].load[j];get_avenrun(x.loads,0,SI_LOAD_SHIFT-FSHIFT);if(original(&x))return 1;for(unsigned j=0;j<64;j++)if(((unsigned char*)&x)[j]!=rows[i].output[j])return 2;}return 0;}
void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for s in ('linux-root','compiler','build','sparc-root','qemu-sparc','endian-source'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc32-sysinfo-composition-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==v for p,v in lock['reused_repo_inputs'].items())
 assert 'select HAVE_PAGE_SIZE_4KB' in (a.linux_root/'arch/sparc/Kconfig').read_text().split('config SPARC32\n')[1].split('config SPARC64\n')[0]
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())['sha256']=='540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387'
 endian=a.endian_source.read_bytes();assert ident(endian)==lock['endian_provider']['source']
 providers=[linked(d/n,compiler,lock,endian) for n in ('cold_a','cold_b')];assert providers[0][1:]==providers[1][1:]
 rng=random.Random(32164095);edges=(0,1,0xffffe,0xfffff,0x100000,0x100001,2**31-1,2**31,U32-1,U32)
 def row(ram,swap):
  x=bytearray(rng.randbytes(64));struct.pack_into('>I',x,16,ram);struct.pack_into('>I',x,32,swap);struct.pack_into('>I',x,52,4096);return bytes(x)
 rows=[((x,edges[(i+j)%len(edges)],y),row(x,y)) for i,x in enumerate(edges) for j,y in enumerate(edges)]
 rows += [((rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32)),row(rng.getrandbits(19 if i%2 else 32),rng.getrandbits(19 if i%2 else 32))) for i in range(512)]
 sha=H.sha256();guards=0
 for loads,raw in rows:
  want=model(loads,raw);sha.update(want)
  for f,*_ in providers:assert compose(f,loads,raw,64)==(0,want)
 for f,*_ in providers:
  loads,raw=rows[1]
  for x,size in ((b'',64),(raw[:-1],64),(raw+b'x',64),(raw,0),(raw,63),(raw,65)):
   assert compose(f,loads,x,size)==(ERR,b'\xa7'*size);guards+=1
  for x in ((),(1,2),(1,2,3,4)):
   assert compose(f,x,raw,64)==(ERR,b'\xa7'*64);guards+=1
  bad=bytearray(raw);struct.pack_into('>I',bad,52,8192);assert compose(f,loads,bytes(bad),64)==(ERR,b'\xa7'*64);guards+=1
  assert compose(f,(1,2,3),raw,64,wrong=True)!=(0,model((1,2,3),raw))
 refs={};flags=['-m32','-mcpu=v8','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start']
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  n=opt+('_negative' if neg else '');p=d/(n+'.c');obj=d/(n+'.o');exe=d/n;p.write_text(cprog(a.linux_root,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',p,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[n]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 r={'status':'PASS','cases_per_provider':len(rows),'providers':2,'guards':guards,'wrong_endian_route_detected':True,'provider':providers[0][1],'objects':providers[0][2],'originals':refs,'transcript_sha256':sha.hexdigest(),'new_hia_exports':0,'physical_target':'HOLD; actual SPARC32 BE C ELF32 QEMU-user only','scope':'supplied loads and copied 4KiB memory values, host buffer staging, no actual system observation or kernel execution'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({k:r[k] for k in ('cases_per_provider','guards','new_hia_exports')}))
if __name__=='__main__':main()
