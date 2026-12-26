#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw already-copied BE SPARC32 public statfs records; no actual filesystem."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sparc32_statfs_values_v1 import author
U32=2**32-1;U64=2**64-1
EXPORTS=('native_linux_statfs_sparc32_values_v1','native_linux_statfs64_sparc32_values_v1')
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 t=lambda p:(linux/p).read_text();s=t('fs/statfs.c');h=t('include/linux/statfs.h');u=t('include/uapi/asm-generic/statfs.h');assert 'mandatory-y += statfs.h' in t('include/uapi/asm-generic/Kbuild') and '#define __BITS_PER_LONG 32' in t('arch/sparc/include/uapi/asm/bitsperlong.h')
 def record(z,n):return re.search(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S).group()
 def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
 return '''typedef unsigned int __u32;
typedef unsigned long long __u64;
typedef unsigned long long u64;
typedef struct {int val[2];} __kernel_fsid_t;
#define __statfs_word __u32
#define ARCH_PACK_STATFS64
#define __user
#define EFAULT 14
#define EOVERFLOW 75
#if !defined(__sparc__) || defined(__arch64__)
#error not sparc32
#endif
_Static_assert(sizeof(long)==4&&__BYTE_ORDER__==__ORDER_BIG_ENDIAN__,"SPARC32 BE");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+record(h,'kstatfs')+'\n'+record(u,'statfs')+'\n'+record(u,'statfs64')+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==88&&sizeof(struct statfs)==64&&sizeof(struct statfs64)==88,"actual target structures");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_spare)==68&&__builtin_offsetof(struct statfs64,f_spare)==68,"actual offsets");
'''
def model(m,d):
 if m:return 0,d
 t,b,bl,bf,ba,fi,ff,f0,f1,nl,fr,fl,*_=struct.unpack('>2I5Q9I4x',d)
 if b>=2**31 or fr>=2**31 or any(x>U32 for x in (bl,bf,ba)) or any(x>U32 and x!=U64 for x in(fi,ff)):return U64-74,b'\xa7'*64
 return 0,struct.pack('>12I16x',t,b,bl,bf,ba,fi&U32,ff&U32,f0,f1,nl,fr,fl)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for name in EXPORTS:
  f=getattr(d,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o

def invoke(f,m,d,il=88,ol=None):
 n=88 if m else 64;ol=n if ol is None else ol;i=C.create_string_buffer(b'\x51'*13+d+b'\x63'*16);o=C.create_string_buffer(b'\xa7'*128);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+n:]==ov[13+n:]
 if rc:assert v==ov
 return rc,v[13:13+n]
def cprog(c,rows,neg):
 fields=[]
 for i,(m,d) in enumerate(rows):
  rc,v=model(m,d);v=bytearray(v)
  if i==0 and neg:v[0]^=1
  fields.append('{%d,%d,%d,{%s},{%s}},'%(m,-75 if rc else 0,len(v),','.join(map(str,d)),','.join(map(str,v))))
 return c+'\nstruct row{unsigned m;int rc;unsigned n;unsigned char in[88],out[88];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];struct kstatfs st;memcpy(&st,r->in,88);unsigned char out[104];for(unsigned j=0;j<104;j++)out[j]=0xa7;int rc=r->m?do_statfs64(&st,(void*)out):do_statfs_native(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<104;j++)if(out[j]!=(rc||j>=r->n?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register int g1 __asm__("g1")=1;register int o0 __asm__("o0")=result;__asm__ volatile("ta 0x10"::"r"(g1),"r"(o0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--sparc-root',type=P.Path,required=True);p.add_argument('--qemu-sparc',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.sparc_root.resolve();emu=a.qemu_sparc.resolve();gcc=root/'usr/bin/sparc64-linux-gnu-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-sparc32-statfs-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='e3ff878af8ab3cc64b3c830640a094c4d69a3c09e2562366ecc7de5e41f2d2ee' and ident(emu.read_bytes())['sha256']=='540e9b0cfabd1dbea2ec778dabe772d67e298087ba743a18f054a0772c9d1387';source=(ROOT/'src/linux_sparc32_statfs_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(321706);edge=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[bytes(88)]
 for k in range(16):
  for val in edge:
   x=[0]*16;x[k]=val if 2<=k<=6 else val&U32;xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
 for i in range(512):
  x=[rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)];xs.append(struct.pack('>2I5Q9I',*x)+rng.randbytes(4))
 rows=[(m,d) for m in (0,1) for d in xs];digest=H.sha256();guards=0;over=0
 for m,d in rows:
  rc,v=invoke(fs[m],m,d);assert (rc,v)==model(m,d);digest.update(struct.pack('<Q',rc)+v);over+=int(bool(rc))
 for m,n in enumerate((64,88)):
  for il,ol in [(0,n),(87,n),(89,n),(88,0),(88,n-1),(88,n+1)]:assert invoke(fs[m],m,xs[0],il,ol)[0]==U64-21;guards+=1
 refs={};flags=['-m32','-mcpu=v8','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'];c=code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'Sparc' in hdr and b'big endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 def fixture(off,n,v):d=bytearray(88);d[off:off+n]=v.to_bytes(n,'big');return bytes(d)
 mutants={}
 for label,old,new,m,d in [('signed_size','valid0:bool = compare.lt(v0,sign)','valid0:bool = compare.le(v0,cap)',0,fixture(4,4,2**31)),('sentinel','sentinel:bool = compare.eq(x,inf)','sentinel:bool = compare.eq(x,cap)',0,fixture(32,8,U64)),('low_word','inp8:usize = const() {"value":12}','inp8:usize = const() {"value":8}',0,fixture(8,8,0x01020304)),('raw_tail','limit:u64 = const() {"value":88}','limit:u64 = const() {"value":84}',1,fixture(84,4,0x12345678))]:
  mut=source.replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm[m],m,d)!=model(m,d);mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'overflow_no_write':over,'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'physical_sparc32':'HOLD; target C actual ELF32 via QEMU-user only','live_fs':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'overflow':over,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
