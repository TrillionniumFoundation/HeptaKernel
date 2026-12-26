#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Supplied MIPS64 compat scalar sentinel projection; no actual resource use."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips64_compat_rlimit_values_v1 import author
A=0x7fffffff;U32=2**32-1;U64=2**64-1;ERR=U64-21
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 s=(linux/'kernel/sys.c').read_text();u=(linux/'include/uapi/linux/resource.h').read_text();c=(linux/'include/linux/compat.h').read_text();h=(linux/'arch/mips/include/asm/compat.h').read_text();generic=(linux/'include/asm-generic/compat.h').read_text()
 assert 'typedef u32 compat_ulong_t;' in generic
 sentinel=re.search(r'^#define COMPAT_RLIM_INFINITY\s+[^\n]+',h,re.M).group()
 rlim=re.search(r'^struct rlimit \{.*?^};',u,re.M|re.S).group();comp=re.search(r'^struct compat_rlimit \{.*?^};',c,re.M|re.S).group()
 start=s.index('if (r32.rlim_cur == COMPAT_RLIM_INFINITY)',s.index('COMPAT_SYSCALL_DEFINE2(setrlimit'));end=s.index('\n\treturn do_prlimit',start)
 forward=s[start:end]
 start=s.index('if (r.rlim_cur > COMPAT_RLIM_INFINITY)',s.index('COMPAT_SYSCALL_DEFINE2(getrlimit'));end=s.index('\n\n\t\tif (copy_to_user',start)
 reverse=s[start:end]
 return '#include <asm/resource.h>\n'+sentinel+'''
typedef unsigned long __kernel_ulong_t;
typedef unsigned int compat_ulong_t;
'''+rlim+'\n'+comp+'''
_Static_assert(sizeof(long)==8&&sizeof(struct rlimit)==16&&sizeof(struct compat_rlimit)==8,"N64 actual kernel numeric widths");
_Static_assert(COMPAT_RLIM_INFINITY==0x7fffffffUL&&RLIM_INFINITY==~0UL,"original sentinels");
static struct rlimit forward(struct compat_rlimit r32){struct rlimit r;
'''+forward+'''
return r;}
static struct compat_rlimit reverse(struct rlimit r){struct compat_rlimit r32;
'''+reverse+'\nreturn r32;}\n'
def model(mode,x):return tuple(min(y,A) if mode else (U64 if y==A else y) for y in x)
def linked(d,compiler,src,old,want):
 d.mkdir(parents=True,exist_ok=True);p=d/'project.o';o=d/'old.o';so=d/'provider.so'
 for f,b in ((p,src),(o,old)):f.write_bytes(run([compiler],input=b,env={'PATH':''}));assert not run(['nm','-u',f]).strip()
 assert ident(o.read_bytes())==want;run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,p,o]);lib=C.CDLL(str(so));fs=[]
 for name in ('native_linux_mips32_rlimit_native_to_rlim64_values_v1','native_linux_mips64el_compat_rlimit_to_32_values_v1','native_linux_mips32_rlimit_rlim64_to_native_values_v1'):
  f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,ident(p.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,n,il=None,ol=None):
 il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+30));prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==prior and v[:13]==before[:13] and v[13+n:]==before[13+n:]
 if rc:assert v==before
 return rc,v[13:13+n]
def end(nr,call):
 return f'void _start(void){{int result={call};register long v0 __asm__("$2")={nr};register long a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}}\n'
def cprog(c,rows,negative):
 lines=[]
 for i,(m,x) in enumerate(rows):
  want=list(model(m,x))
  if negative and i==0:want[0]^=1
  lines.append('{%d,{%s},{%s}},'%(m,','.join(str(y)+'UL' for y in x),','.join(str(y)+'UL' for y in want)))
 return c+'''
struct row{unsigned mode;unsigned long in[2],out[2];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*p=&rows[i];if(p->mode){struct rlimit x={p->in[0],p->in[1]};struct compat_rlimit y=reverse(x);if(y.rlim_cur!=p->out[0]||y.rlim_max!=p->out[1])return 2;}else{struct compat_rlimit x={p->in[0],p->in[1]};struct rlimit y=forward(x);if(y.rlim_cur!=p->out[0]||y.rlim_max!=p->out[1])return 2;}}return 0;}
'''+end(5058,'evaluate()')
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','mips-root','qemu-mips64el','qemu-mipsel','qemu-mipsn32el'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();linux=a.linux_root.resolve();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.mips_root.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 emus={'32':a.qemu_mipsel.resolve(),'n32':a.qemu_mipsn32el.resolve(),'64':a.qemu_mips64el.resolve()}
 lock=json.loads((ROOT/'compatibility/linux-mips64-compat-rlimit-values-v1-source-lock.json').read_bytes());assert all(ident((linux/p).read_bytes())==i for p,i in lock['source'].items())
 assert '95\tn32\tgetrlimit\t\t\tcompat_sys_getrlimit' in (linux/'arch/mips/kernel/syscalls/syscall_n32.tbl').read_text() and '155\tn32\tsetrlimit\t\t\tcompat_sys_setrlimit' in (linux/'arch/mips/kernel/syscalls/syscall_n32.tbl').read_text()
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2'
 expected={'32':'40be2a933d47494134ddc8947ce09c41af6ea29056a4e552da8e8cd8375f2229','n32':'572f2913d3295c63b14702ea463f8dc77e6d80239e27db1be4dc94442cfd7d86','64':'34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149'};assert all(ident(v.read_bytes())['sha256']==expected[k] for k,v in emus.items())
 old=(ROOT/'src/linux_mips32_rlimit_values_v1.hepta').read_bytes();src=(ROOT/'src/linux_mips64el_compat_rlimit_to_32_values_v1.hepta').read_bytes();assert ident(old)==lock['prior_mips32']['source'] and src==author(old).encode()
 prov=[linked(d/('cold_'+i),compiler,src,old,lock['prior_mips32']['object']) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 rng=random.Random(2147483647);rows=[]
 for m in (0,1):
  edge=[0,1,A-1,A,A+1,A+2,U32-1,U32]+([U32+1,2**63-1,2**63,U64] if m else [])
  rows += [(m,(x,y)) for x in edge for y in edge]
  rows += [(m,(rng.getrandbits(64 if m else 32),rng.getrandbits(64 if m else 32))) for _ in range(512)]
 sha=H.sha256();different=0;guards=0
 for m,x in rows:
  raw=struct.pack('<2Q' if m else '<2I',*x);want=struct.pack('<2I' if m else '<2Q',*model(m,x));sha.update(want)
  for fs,*_ in prov:assert invoke(fs[m],raw,len(want))==(0,want)
  if m:
   rc,v=invoke(prov[0][0][2],raw,8);assert rc==0;different+=int(v!=want)
 assert different>0
 for fs,*_ in prov:
  for m,x in ((0,(1,A)),(1,(U64,A+1))):
   raw=struct.pack('<2Q' if m else '<2I',*x);ol=8 if m else 16;il=len(raw)
   for bad_i,bad_o in ((0,ol),(il-1,ol),(il+1,ol),(il,0),(il,ol-1),(il,ol+1)):
    assert invoke(fs[m],raw,ol,bad_i,bad_o)[0]==ERR;guards+=1
 def flags(abi):
  return ['-mabi='+abi,'-march='+('mips32r2' if abi=='32' else 'mips64r2'),'-ffreestanding','-fno-builtin','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start','-I'+str(linux/'arch/mips/include/uapi'),'-I'+str(linux/'include/uapi')]
 refs={};headers={}
 for abi,expected_u,sz,nr in (('32','0x7fffffffUL',4,4001),('n32','0xffffffffUL',4,6058),('64','~0UL',8,5058)):
  p=d/('header_'+abi+'.c');out=d/('header_'+abi);p.write_text('#include <asm/resource.h>\n_Static_assert(sizeof(unsigned long)=='+str(sz)+'&&RLIM_INFINITY==('+expected_u+'),"original UAPI sentinel");\n'+end(nr,'0'));run([gcc,'-O2',*flags(abi),p,'-o',out],env=env);hdr=run(['readelf','-Wh',out]);assert b'MIPS' in hdr and (b'ELF64' in hdr if abi=='64' else b'ELF32' in hdr) and (b'abi2' in hdr if abi=='n32' else True);assert S.run([str(emus[abi]),str(out)]).returncode==0
  headers[abi]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'public_uapi_sentinel':expected_u,'rc':0}
 c=original(linux)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  n=opt+('_negative' if neg else '');p=d/(n+'.c');out=d/n;p.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,*flags('64'),p,'-o',out],env=env);hdr=run(['readelf','-Wh',out]);assert b'ELF64' in hdr and b'MIPS' in hdr and b'little endian' in hdr
  rc=S.run([str(emus['64']),str(out)]).returncode;assert rc==(2 if neg else 0);refs[n]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
 mutants={}
 for name,x,y,w in [('old_native_threshold','threshold:u64 = const() {"value":2147483647}','threshold:u64 = const() {"value":4294967295}',A+1),('off_by_one','threshold:u64 = const() {"value":2147483647}','threshold:u64 = const() {"value":2147483648}',A+1),('wrong_sentinel','sentinel:u64 = const() {"value":2147483647}','sentinel:u64 = const() {"value":2147483646}',U64)]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;fs,obj,_=linked(d/name,compiler,mut,old,lock['prior_mips32']['object']);assert invoke(fs[1],struct.pack('<2Q',w,w),8)!=(0,struct.pack('<2I',*model(1,(w,w))));mutants[name]=obj
 r={'status':'PASS','cases_per_provider':len(rows),'forward_cases':sum(1 for m,_ in rows if not m),'reverse_cases':sum(1 for m,_ in rows if m),'old_native32_reverse_divergence':different,'guards':guards,'mutants':mutants,'object':prov[0][1],'provider':prov[0][2],'prior_mips32_object':lock['prior_mips32']['object'],'originals':refs,'target_uapi_headers':headers,'mips_compiler':ident(gcc.read_bytes()),'qemu':{k:ident(v.read_bytes()) for k,v in emus.items()},'transcript_sha256':sha.hexdigest(),'new_hia_exports':1,'scope':'already copied supplied scalar values only; no actual resource limits, task or user memory','physical_mips':'HOLD; actual N64 C and O32/N32/N64 header ELF under QEMU-user only, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'old_native32_divergence':different,'guards':guards}))
if __name__=='__main__':main()
