#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Public O32 copied statfs layout values only; no FS or real syscall."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips32_statfs_values_v1 import author,PROFILES
U64=2**64-1;U32=2**32-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 t=lambda p:(linux/p).read_text();s=t('fs/statfs.c');h=t('include/linux/statfs.h');a=t('arch/mips/include/uapi/asm/statfs.h');assert '(_MIPS_SIM == _MIPS_SIM_ABI32)' in a
 def record(z,n):return re.findall(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S)
 def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
 large=record(a,'statfs64');assert len(large)==2
 return '''typedef unsigned long long u64;
typedef unsigned long long __u64;
typedef unsigned int __u32;
typedef struct {int val[2];} __kernel_fsid_t;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
#ifdef __mips64
#error not O32
#endif
#ifndef __MIPSEL__
#error not little endian
#endif
_Static_assert(_MIPS_SIM==1&&sizeof(long)==4,"O32");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+record(h,'kstatfs')[0]+'\n'+record(a,'statfs')[0]+'\n'+large[0]+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==88&&sizeof(struct statfs)==68&&sizeof(struct statfs64)==96,"actual layout");
_Static_assert(__builtin_offsetof(struct kstatfs,f_blocks)==8&&__builtin_offsetof(struct kstatfs,f_fsid)==48&&__builtin_offsetof(struct kstatfs,f_namelen)==56&&__builtin_offsetof(struct kstatfs,f_spare)==68,"input offsets");
_Static_assert(__builtin_offsetof(struct statfs64,f_blocks)==16&&__builtin_offsetof(struct statfs64,f_spare)==72,"large order");
'''
def transport(x):return struct.pack('<2I5Q9I4x',*x)
def model(m,x):
 t,b,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,fl,*_=x
 if m==0:
  if b>=2**31 or fr>=2**31 or any(v>U32 for v in (bl,bf,ba)) or any(v>U32 and v!=U64 for v in (fi,ff)):return U64-74,b'\xa7'*68
  return 0,struct.pack('<12I20x',t,b,fr,bl,bf,fi&U32,ff&U32,ba,fs0,fs1,nl,fl)
 return 0,struct.pack('<3I4x5Q4I24x',t,b,fr,bl,bf,fi,ff,ba,fs0,fs1,nl,fl)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for name,*_ in PROFILES:
  f=getattr(d,'native_linux_statfs_mips32_'+name+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o

def invoke(f,m,x,il=88,ol=None):
 n=PROFILES[m][1];ol=n if ol is None else ol;i=C.create_string_buffer(b'\x51'*13+transport(x)+b'\x63'*16);o=C.create_string_buffer(b'\xa7'*128);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+n:]==ov[13+n:]
 if rc:assert v==ov
 return rc,v[13:13+n]
def cprog(code,rows,neg):
 fields=[]
 for i,(m,x) in enumerate(rows):
  rc,v=model(m,x);v=bytearray(v)
  if neg and i==0:v[0]^=1
  fields.append('{%d,%d,%d,{%s},{%s}},'%(m,-75 if rc else 0,len(v),','.join(str(v)+'ULL' for v in x),','.join(map(str,v))))
 return code+'\nstruct row{unsigned m;int rc;unsigned n;u64 x[16];unsigned char out[96];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];const u64*x=r->x;struct kstatfs st;st.f_type=x[0];st.f_bsize=x[1];st.f_blocks=x[2];st.f_bfree=x[3];st.f_bavail=x[4];st.f_files=x[5];st.f_ffree=x[6];st.f_fsid.val[0]=x[7];st.f_fsid.val[1]=x[8];st.f_namelen=x[9];st.f_frsize=x[10];st.f_flags=x[11];for(unsigned j=0;j<4;j++)st.f_spare[j]=x[12+j];unsigned char out[112];for(unsigned j=0;j<112;j++)out[j]=0xa7;int rc=r->m?do_statfs64(&st,(void*)out):do_statfs_native(&st,(void*)out);if(rc!=r->rc)return 1;for(unsigned j=0;j<112;j++)if(out[j]!=(rc||j>=r->n?0xa7:r->out[j]))return 2;}return 0;}
void _start(void){int result=evaluate();register int v0 __asm__("$2")=4001;register int a0 __asm__("$4")=result;__asm__ volatile("syscall"::"r"(v0),"r"(a0):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--qemu-mipsel',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();emu=a.qemu_mipsel.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-mips32-statfs-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='40be2a933d47494134ddc8947ce09c41af6ea29056a4e552da8e8cd8375f2229';source=(ROOT/'src/linux_mips32_statfs_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(8950312);edge=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[tuple([0]*16)]
 for k in range(16):
  for v in edge:x=[0]*16;x[k]=v if 2<=k<=6 else v&U32;xs.append(tuple(x))
 for i in range(512):xs.append(tuple(rng.getrandbits(64 if 2<=k<=6 and not i%2 else 31 if i%2 and k in (1,10) else 32) for k in range(16)))
 rows=[(m,x) for m in (0,1) for x in xs];digest=H.sha256();guards=0;over=0
 for m,x in rows:
  rc,v=invoke(fs[m],m,x);assert (rc,v)==model(m,x);digest.update(struct.pack('<Q',rc)+v);over+=int(bool(rc))
 for m,(_,n,_) in enumerate(PROFILES):
  for il,ol in [(0,n),(87,n),(89,n),(88,0),(88,n-1),(88,n+1)]:assert invoke(fs[m],m,xs[0],il,ol)[0]==U64-21;guards+=1
 refs={};flags=['-mabi=32','-march=mips32r2','-fno-pic','-mno-abicalls','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start'];c=code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF32' in hdr and b'MIPS' in hdr and b'little endian' in hdr and b'o32' in hdr and b'mips32r2' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,m,idx,val in [('signed_size','valid0:bool = compare.lt(v0,sign)','valid0:bool = compare.le(v0,cap)',0,1,2**31),('sentinel','sentinel:bool = compare.eq(x,inf)','sentinel:bool = compare.eq(x,cap)',0,5,U64),('reorder','inp8:usize = const() {"value":60}','inp8:usize = const() {"value":32}',0,10,1),('large_pad','empty:u8 = const() {"value":0}','empty:u8 = const() {"value":1}',1,0,0)]:
  pos=source.index(b'fn native_linux_statfs_mips32_statfs64_values_v1') if label=='large_pad' else 0;mut=source[:pos]+source[pos:].replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);x=[0]*16;x[idx]=val;assert invoke(fm[m],m,x)!=model(m,x);mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'overflow_no_write':over,'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'physical_o32':'HOLD; true original ELF32 under QEMU-user, HIA x64 only','live_fs':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'overflows':over,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
