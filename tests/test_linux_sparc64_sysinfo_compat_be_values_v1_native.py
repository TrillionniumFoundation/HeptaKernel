#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual SPARC64 BE supplied 8KiB native scale to compat copied wire."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,struct,subprocess as S
from test_linux_compat_sysinfo_large_values_v1_native import original,ident,run,U32,U64
ROOT=P.Path(__file__).resolve().parents[1];PAGE=8192;ERR=U64-21;BAD=2**63;FIELDS=(32,40,48,56,64,72,88,96)
MEM_DESC=tuple((off,64) for off in FIELDS)+((104,32),)
ALL_DESC=tuple((off,64) for off in (0,8,16,24,*FIELDS))+((80,16),(104,32))
COMPAT_DESC=tuple((off,32) for off in (*range(0,40,4),44,48,52))+((40,16),)
def linked(d,compiler,lock,endian):
 d.mkdir(parents=True,exist_ok=True);objects={}
 for n,b,want in (('endian',endian,lock['endian_provider']['object']),('scale',(ROOT/'src/linux_sysinfo64_scale_large_pages_values_v1.hepta').read_bytes(),lock['scale_object']),('compat',(ROOT/'src/linux_compat_sysinfo_large_values_v1.hepta').read_bytes(),lock['compat_object'])):
  p=d/(n+'.o');p.write_bytes(run([compiler],input=b,env={'PATH':''}));assert ident(p.read_bytes())==want and not run(['nm','-u',p]).strip();objects[n]=ident(p.read_bytes())
 so=d/'provider.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,*[d/(n+'.o') for n in objects]]);lib=C.CDLL(str(so));f={}
 for e in ('le','be'):
  for w in (16,32,64):
   fn=getattr(lib,f'native_linux_get_unaligned_{e}{w}_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64];fn.restype=C.c_uint64;f['get',e,w]=fn
   fn=getattr(lib,f'native_linux_put_unaligned_{e}{w}_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_uint64];fn.restype=C.c_uint64;f['put',e,w]=fn
  fn=getattr(lib,f'native_linux_get_unaligned_{e}64_checked_v1');fn.argtypes=[C.c_void_p,C.c_size_t,C.c_uint64,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64;f['checked',e]=fn
 for n,sym in (('scale','native_linux_sysinfo64_scale_large_pages_values_v1'),('compat','native_linux_compat_sysinfo_large_values_v1')):
  fn=getattr(lib,sym);fn.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];fn.restype=C.c_uint64;f[n]=fn
 assert len(run(['nm','-D','--defined-only',so]).splitlines())==22
 return f,ident(so.read_bytes()),objects

def scale_model(raw):
 r,s=(struct.unpack_from('>Q',raw,i)[0] for i in (32,64));assert struct.unpack_from('>I',raw,104)[0]==PAGE
 if (r+s)*PAGE>U64:return raw
 out=bytearray(raw)
 for i in FIELDS:struct.pack_into('>Q',out,i,struct.unpack_from('>Q',raw,i)[0]*PAGE&U64)
 struct.pack_into('>I',out,104,1);return bytes(out)
def project_model(raw):
 vals=list(struct.unpack_from('>4Q',raw));mem=[struct.unpack_from('>Q',raw,i)[0] for i in FIELDS];u=struct.unpack_from('>I',raw,104)[0]
 assert u in (1,PAGE)
 if u==1 and (mem[0]>U32 or mem[4]>U32):mem=[x>>13 for x in mem];u=PAGE
 return struct.pack('>10IHH3I8x',*[x&U32 for x in vals+mem[:6]],struct.unpack_from('>H',raw,80)[0],0,*[x&U32 for x in mem[6:]],u)
def convert(f,raw,desc,source,target):
 # All integer reads/writes are actual HIA. Host only stages byte arrays.
 n=len(raw);src=C.create_string_buffer(b'q'*7+raw+b'c'*9);dest=C.create_string_buffer(b'q'*7+raw+b'c'*9);sp=C.addressof(src)+7;dp=C.addressof(dest)+7;before=bytes(src)
 for off,width in desc:
  if width==64:
   temp=C.create_string_buffer(8)
   assert f['checked',source](sp,n,off,temp,8)==0
   value=f['get','le',64](temp,8,0) # width checked: legitimate 2^63 not an error
  else:
   value=f['get',source,width](sp,n,off);assert value!=BAD
  assert f['put',target,width](dp,n,off,value)==0
 assert bytes(src)==before and bytes(dest)[:7]==b'q'*7 and bytes(dest)[7+n:]==b'c'*9+b'\0'
 return bytes(dest)[7:7+n]
def invoke(f,raw,n):
 src=C.create_string_buffer(b'q'*13+raw+b'c'*16);out=C.create_string_buffer(b'\xa7'*(n+30));before=bytes(out);prior=bytes(src)
 rc=f(C.addressof(src)+13,len(raw),C.addressof(out)+13,n);value=bytes(out);assert bytes(src)==prior and value[:13]==before[:13] and value[13+n:]==before[13+n:]
 if rc:assert value==before
 return rc,value[13:13+n]
def scale_be(f,raw):
 if len(raw)!=112:return ERR,b'\xa7'*112
 # The reused source covers three pages; this target-specific wire lane
 # admits only the explicit 8KiB unit before applying it.
 check=C.create_string_buffer(raw)
 if f['get','be',32](check,112,104)!=PAGE:return ERR,b'\xa7'*112
 stage=convert(f,raw,MEM_DESC,'be','le');rc,out=invoke(f['scale'],stage,112)
 return (rc,out) if rc else (0,convert(f,out,MEM_DESC,'le','be'))
def compat_be(f,raw,wrong=False):
 if len(raw)!=112:return ERR,b'\xa7'*64
 stage=convert(f,raw,ALL_DESC,'le' if wrong else 'be','le');rc,out=invoke(f['compat'],stage+struct.pack('<Q',PAGE),64)
 return (rc,out) if rc else (0,convert(f,out,COMPAT_DESC,'le','be'))
def cprog(c,rows,negative):
 entries=[]
 for i,(raw,chain) in enumerate(rows):
  inter=scale_model(raw) if chain else raw;want=bytearray(project_model(inter))
  if negative and i==0:want[0]^=1
  entries.append('{%d,{%s},{%s},{%s}},'%(chain,','.join(map(str,raw)),','.join(map(str,inter)),','.join(map(str,want))))
 return c+'''
struct row{unsigned chain;unsigned char input[112],inter[112],output[64];};
static const struct row rows[]={
'''+ '\n'.join(entries)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){struct sysinfo x;unsigned char out[64];memcpy(&x,rows[i].input,112);if(rows[i].chain&&native_scale(&x))return 1;for(unsigned j=0;j<112;j++)if(((unsigned char*)&x)[j]!=rows[i].inter[j])return 3;project_8192(x,out);for(unsigned j=0;j<64;j++)if(out[j]!=rows[i].output[j])return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','sparc-root','qemu-sparc64','endian-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();linux=a.linux_root.resolve();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc64-sysinfo-compat-be-values-v1-source-lock.json').read_bytes());assert all(ident((linux/p).read_bytes())==i for p,i in lock['source'].items()) and all(ident((ROOT/p).read_bytes())==i for p,i in lock['reused_repo_inputs'].items())
 assert 'select HAVE_PAGE_SIZE_8KB' in (linux/'arch/sparc/Kconfig').read_text().split('config SPARC64\n')[1]
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())==lock['qemu_sparc64']
 endian=a.endian_source.read_bytes();assert ident(endian)==lock['endian_provider']['source'];prov=[linked(d/('cold_'+i),compiler,lock,endian) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 rng=random.Random(648192);cap=U64//PAGE;edges=(0,1,U32-1,U32,U32+1,cap-1,cap,cap+1,2**63,U64)
 def raw(r,s,u):
  x=bytearray(rng.randbytes(112));struct.pack_into('>Q',x,32,r);struct.pack_into('>Q',x,64,s);struct.pack_into('>I',x,104,u);return bytes(x)
 rows=[(raw(r,s,u),0) for r in edges for s in edges for u in (1,PAGE)]+[(raw(r,s,PAGE),1) for r in edges for s in edges]+[(raw(rng.getrandbits(64 if i%2 else 30),rng.getrandbits(64 if i%2 else 30),1 if i%2 else PAGE),0) for i in range(128)]+[(raw(rng.getrandbits(64 if i%2 else 48),rng.getrandbits(64 if i%2 else 48),PAGE),1) for i in range(128)]
 sha=H.sha256();guards=0
 for r,chain in rows:
  inter=scale_model(r) if chain else r;want=project_model(inter);sha.update(inter+want)
  for f,*_ in prov:
   if chain:assert scale_be(f,r)==(0,inter)
   assert compat_be(f,inter)==(0,want)
 for f,*_ in prov:
  r=rows[0][0]
  for v in (b'',r[:-1],r+b'x'):
   assert compat_be(f,v)==(ERR,b'\xa7'*64) and scale_be(f,v)==(ERR,b'\xa7'*112);guards+=2
  for u in (0,2,4096,16384,65536,U32):
   bad=raw(1,2,u);assert compat_be(f,bad)==(ERR,b'\xa7'*64) and scale_be(f,bad)==(ERR,b'\xa7'*112);guards+=2
  assert compat_be(f,raw(1,2,PAGE),wrong=True)[0]==ERR
 refs={};flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(linux)
 for opt,negative in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if negative else '');p=d/(label+'.c');obj=d/(label+'.o');exe=d/label;p.write_text(cprog(c,rows,negative));run([gcc,'-'+opt,*flags,'-c',p,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if negative else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 result={'status':'PASS','cases_per_provider':len(rows),'direct_cases':sum(1 for _,c in rows if not c),'chain_cases':sum(1 for _,c in rows if c),'guards':guards,'wrong_endian_route_rejected':True,'provider':prov[0][1],'objects':prov[0][2],'originals':refs,'transcript_sha256':sha.hexdigest(),'new_hia_exports':0,'physical_sparc64':'HOLD; real SPARC64 BE ELF64 C QEMU-user only, HIA x64','scope':'explicit supplied 8KiB copied memory values and compat fields; no actual observations/configuration'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({k:result[k] for k in ('cases_per_provider','direct_cases','chain_cases','guards')}))
if __name__=='__main__':main()
