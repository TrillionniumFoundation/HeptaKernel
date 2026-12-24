#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original SPARC64 copied compat64 fields, reuse actual s390 BE projection."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S
ROOT=P.Path(__file__).resolve().parents[1];U32=2**32-1;U64=2**64-1;OVER=U64-74;ERR=U64-21
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def model(x):
 typ,bs,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,flags,*_=x
 if bs>U32 or fr>U32:return OVER,b'\xa7'*88
 return 0,struct.pack('>2I5Q5I20x',typ&U32,bs,bl,bf,ba,fi,ff,fs0,fs1,nl&U32,fr,flags&U32)
def transport(x):return struct.pack('<7Q2I7Q',*x)
def original(linux):
 s=(linux/'fs/statfs.c').read_text();h=(linux/'include/linux/statfs.h').read_text();g=(linux/'include/uapi/asm-generic/statfs.h').read_text()
 assert '#ifndef ARCH_PACK_COMPAT_STATFS64' in g
 def rec(txt,n):return re.search(r'^struct '+n+r' \{.*?^}[^\n]*;',txt,re.M|re.S).group()
 start=s.index('static int put_compat_statfs64');end=s.index('\n\tif (copy_to_user(ubuf, &buf, sizeof(struct compat_statfs64)))',start)
 fragment=s[start:end]+'\n memcpy(ubuf,&buf,sizeof(buf));\n return 0;\n}'
 return '''typedef unsigned long long u64;
typedef unsigned long long __u64;
typedef unsigned int __u32;
typedef struct {int val[2];} __kernel_fsid_t;
#define __user
#define EOVERFLOW 75
#define ARCH_PACK_COMPAT_STATFS64
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
'''+rec(h,'kstatfs')+'\n'+rec(g,'compat_statfs64')+'\n'+fragment+'''
_Static_assert(sizeof(long)==8&&sizeof(struct kstatfs)==120&&sizeof(struct compat_statfs64)==88,"actual SPARC64 compat size");
_Static_assert(__builtin_offsetof(struct compat_statfs64,f_fsid)==48&&__builtin_offsetof(struct compat_statfs64,f_spare)==68,"mixed target layout");
'''
def cprog(c,rows,negative):
 lines=[]
 for i,x in enumerate(rows):
  rc,v=model(x);v=bytearray(v)
  if negative and i==0:v[0]^=1
  lines.append('{%d,{%s},{%s}},'%(-75 if rc else 0,','.join(str(z)+'ULL' for z in x),','.join(map(str,v))))
 return c+'''
struct row{int rc;u64 x[16];unsigned char output[88];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];const u64*x=r->x;struct kstatfs st;st.f_type=x[0];st.f_bsize=x[1];st.f_blocks=x[2];st.f_bfree=x[3];st.f_bavail=x[4];st.f_files=x[5];st.f_ffree=x[6];st.f_fsid.val[0]=x[7];st.f_fsid.val[1]=x[8];st.f_namelen=x[9];st.f_frsize=x[10];st.f_flags=x[11];for(unsigned j=0;j<4;j++)st.f_spare[j]=x[12+j];unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=put_compat_statfs64((void*)out,&st);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=88?0xa7:r->output[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register long g1 __asm__("g1")=1;register long o0 __asm__("o0")=result;__asm__ volatile("ta 0x6d"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def linked(d,compiler,new,old,want):
 d.mkdir(parents=True,exist_ok=True);a=d/'wrapper.o';b=d/'s390.o';so=d/'provider.so'
 for p,src in ((a,new),(b,old)):p.write_bytes(run([compiler],input=src,env={'PATH':''}))
 assert ident(b.read_bytes())==want and run(['nm','-u',a]).decode().split()==['U','native_linux_statfs_s390x_values_v1'] and not run(['nm','-u',b]).strip()
 run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,a,b]);assert not run(['nm','-u',so]).strip();assert len(run(['nm','-D','--defined-only',so]).splitlines())==2
 lib=C.CDLL(str(so));fs=[]
 for n in ('native_linux_statfs_sparc64_compat64_values_v1','native_linux_statfs_s390x_values_v1'):
  f=getattr(lib,n);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,ident(a.read_bytes()),ident(so.read_bytes())
def invoke(f,x,il=120,ol=88):
 i=C.create_string_buffer(b'q'*13+transport(x)+b'c'*16);o=C.create_string_buffer(b'\xa7'*120);before=bytes(o);prior=bytes(i)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==prior and v[:13]==before[:13] and v[101:]==before[101:]
 if rc:assert v==before
 return rc,v[13:101]
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','sparc-root','qemu-sparc64'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc64.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc64-compat-statfs64-values-v1-source-lock.json').read_bytes());assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items())
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())==lock['qemu_sparc64']
 old=(ROOT/'src/linux_cross_statfs_values_v1.hepta').read_bytes();assert ident(old)==lock['prior_s390']['source'];src=(ROOT/'src/linux_sparc64_compat_statfs64_values_v1.hepta').read_bytes()
 providers=[linked(d/('cold_'+i),compiler,src,old,lock['prior_s390']['object']) for i in ('a','b')];assert providers[0][1:]==providers[1][1:]
 rng=random.Random(64888);rows=[tuple([0]*16)];edge=(0,1,2**31-1,2**31,U32,U32+1,2**63,U64,0x102030405060708)
 for k in range(16):
  for v in edge:
   x=[0]*16;x[k]=v&U32 if k in (7,8) else v;rows.append(tuple(x))
 rows += [tuple(rng.getrandbits(32 if k in (7,8) or (i%2 and k in (1,10)) else 64) for k in range(16)) for i in range(512)]
 sha=H.sha256();over=guards=0
 for x in rows:
  want=model(x);sha.update(struct.pack('<Q',want[0])+want[1]);over+=int(bool(want[0]))
  for (f,prior),*unused in providers:
   assert invoke(f,x)==want
   old_observation=invoke(prior,x);assert old_observation[0]==0
   if want[0]==0:assert old_observation==want
 for (f,prior),*unused in providers:
  for il,ol in ((0,88),(119,88),(121,88),(120,0),(120,87),(120,89)):
   assert invoke(f,rows[0],il,ol)[0]==ERR;guards+=1
 refs={};flags=['-m64','-mcpu=v9','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-pie','-nostdlib','-static','-Wl,-e,_start'];c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');obj=d/(label+'.o');exe=d/label;p.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,*flags,'-c',p,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'Sparc' in hdr and b'big endian' in hdr
  rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,x,y,k in [('bsize_wrong_offset','bsize:u64 = const() {"value":12}','bsize:u64 = const() {"value":8}',1),('frsize_wrong_offset','frsize:u64 = const() {"value":76}','frsize:u64 = const() {"value":72}',10),('inverted_overflow','fits:bool = compare.eq(both,zero)','fits:bool = compare.ne(both,zero)',1)]:
  mut=src.replace(x.encode(),y.encode(),1);assert mut!=src;(f,_),obj,_=linked(d/label,compiler,mut,old,lock['prior_s390']['object']);w=[0]*16;w[k]=U32+1;assert invoke(f,tuple(w))!=model(tuple(w));mutants[label]=obj
 result={'status':'PASS','cases_per_provider':len(rows),'original_overflow_no_write':over,'old_s390_value_only_accepts_these_overflow_inputs':over,'guards':guards,'mutants':mutants,'object':providers[0][1],'provider':providers[0][2],'prior_s390_object':lock['prior_s390']['object'],'originals':refs,'transcript_sha256':sha.hexdigest(),'new_hia_exports':1,'scope':'supplied anonymous statfs numeric fields, original local copied value projection only; no actual filesystem, identity, permissions, user memory','physical_sparc64':'HOLD; real SPARC64 BE C ELF64 QEMU-user, native HIA x64'}
 (d/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'overflow':over,'guards':guards}))
if __name__=='__main__':main()
