#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied Alpha rlimit64 sentinel-bit representation, no task or actual resource limit."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_alpha_rlimit_values_v1 import author,PROFILES
U64=2**64-1;A=2**63-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 t=lambda p:(linux/p).read_text();s=t('kernel/sys.c');u=t('include/uapi/linux/resource.h');a=t('arch/alpha/include/uapi/asm/resource.h');p=t('include/uapi/asm-generic/posix_types.h');assert 'typedef unsigned long\t__kernel_ulong_t;' in p
 def record(z,n):return re.search(r'^struct '+n+r' \{.*?^};',z,re.M|re.S).group()
 def fn(n):return re.search(r'^static (?:inline bool|void) '+n+r'\(.*?^}',s,re.M|re.S).group()
 return '''typedef unsigned long __kernel_ulong_t;
typedef unsigned long long __u64;
typedef _Bool bool;
#define BITS_PER_LONG (__SIZEOF_LONG__*8)
#define ULONG_MAX (~0UL)
_Static_assert(sizeof(long)==8,"Alpha LP64");
'''+re.search(r'^#define RLIM_INFINITY.*',a,re.M).group()+'\n'+re.search(r'^#define RLIM64_INFINITY.*',u,re.M).group()+'\n'+record(u,'rlimit')+'\n'+record(u,'rlimit64')+'\n'+'\n'.join(fn(n) for n in ('rlim64_is_infinity','rlim_to_rlim64','rlim64_to_rlim'))+'''
_Static_assert(sizeof(struct rlimit)==16&&sizeof(struct rlimit64)==16,"original structure");
_Static_assert(RLIM_INFINITY==0x7fffffffffffffffUL&&RLIM64_INFINITY==0xffffffffffffffffULL,"original sentinel");
'''
def model(m,x):old,new=(A,U64) if m==0 else (U64,A);return tuple(new if v==old else v for v in x)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for name,*_ in PROFILES:
  f=getattr(d,'native_linux_alpha_rlimit_'+name+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o

def invoke(f,x,il=16,ol=16):
 i=C.create_string_buffer(b'\x33'*13+struct.pack('<QQ',*x)+b'\x74'*16);o=C.create_string_buffer(b'\xaa'*64);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and ov[:13]==v[:13] and ov[29:]==v[29:]
 if rc:assert v==ov
 return rc,struct.unpack('<QQ',v[13:29])
def cprog(code,rows,neg):
 fields=[]
 for i,(m,x) in enumerate(rows):
  y=list(model(m,x))
  if neg and i==0:y[0]^=1
  fields.append('{%d,{%dULL,%dULL},{%dULL,%dULL}},'%(m,*x,*y))
 return code+'\nstruct row{unsigned m;__u64 x[2],out[2];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
int main(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];if(r->m){struct rlimit64 in={r->x[0],r->x[1]};struct rlimit out;rlim64_to_rlim(&in,&out);if(out.rlim_cur!=r->out[0]||out.rlim_max!=r->out[1])return 2;}else{struct rlimit in={r->x[0],r->x[1]};struct rlimit64 out;rlim_to_rlim64(&in,&out);if(out.rlim_cur!=r->out[0]||out.rlim_max!=r->out[1])return 2;}}return 0;}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--alpha-root',type=P.Path,required=True);p.add_argument('--alpha-lib',type=P.Path,required=True);p.add_argument('--qemu-alpha',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.alpha_root.resolve();lib=a.alpha_lib.resolve();emu=a.qemu_alpha.resolve();gcc=root/'usr/bin/alpha-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-alpha-rlimit-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='4f9a09111e74b022e8b21f7423631b06b778ccab13880260b19e2b1889737edb' and ident(emu.read_bytes())['sha256']=='fd729e90326f52e7fd0b0c46c666e50d67803a1f9fca4e524e3ce1061d9bc4d5';source=(ROOT/'src/linux_alpha_rlimit_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(69379);edge=(0,1,2**31-1,2**31,2**32-1,2**32,A-1,A,A+1,A+2,U64-1,U64);rows=[]
 for m in (0,1):rows.extend((m,(x,y)) for x in edge for y in edge);rows.extend((m,(rng.getrandbits(64),rng.getrandbits(64))) for _ in range(512))
 digest=H.sha256();guards=0
 for m,x in rows:
  rc,y=invoke(fs[m],x);assert rc==0 and y==model(m,x);digest.update(struct.pack('<QQ',*y))
 for m in (0,1):
  for il,ol in ((0,16),(15,16),(17,16),(16,0),(16,15),(16,17)):assert invoke(fs[m],(1,2),il,ol)[0]==U64-21;guards+=1
 ref={};flags=['-static','-B'+str(lib)+'/', '-L'+str(lib)]
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(original(a.linux_root),rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Alpha' in hdr and b'little endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);ref[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,m,x in [('wrong_native_sentinel','old:u64 = const() {"value":9223372036854775807}','old:u64 = const() {"value":18446744073709551615}',0,(A,1)),('wrong_reverse_sentinel','new:u64 = const() {"value":9223372036854775807}','new:u64 = const() {"value":18446744073709551615}',1,(U64,1)),('no_saturation','equal:bool = compare.eq(x,old)','equal:bool = compare.ge(x,old)',0,(A+1,A+2))]:
  mut=source.replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm[m],x)!=(0,model(m,x));mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':ref,'mutants':mutants,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'libc':ident((lib/'libc.a').read_bytes()),'crt1':ident((lib/'crt1.o').read_bytes()),'physical_alpha':'HOLD; real Alpha target ELF64 C runs QEMU-user only','live_rlimit':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
