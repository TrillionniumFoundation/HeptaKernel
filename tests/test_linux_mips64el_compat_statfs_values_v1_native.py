#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""LP64 MIPS copied compat statfs records, no FS or operational syscall."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips64el_compat_statfs_values_v1 import author,PROFILES
U64=2**64-1;U32=2**32-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 t=lambda p:(linux/p).read_text();s=t('fs/statfs.c');h=t('include/linux/statfs.h');a=t('arch/mips/include/uapi/asm/statfs.h');c=t('arch/mips/include/asm/compat.h');assert 'typedef __kernel_fsid_t\tcompat_fsid_t;' in t('include/asm-generic/compat.h')
 def record(z,n):return re.search(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S).group()
 def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
 return '''typedef unsigned long long u64;
typedef unsigned long long __u64;
typedef unsigned int __u32;
typedef struct {int val[2];} __kernel_fsid_t;
typedef __kernel_fsid_t compat_fsid_t;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
#ifndef __MIPSEL__
#error not little endian
#endif
_Static_assert(_MIPS_SIM==3&&sizeof(long)==8,"N64");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static int copied(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return 0;}
#define copy_to_user copied
'''+record(h,'kstatfs')+'\n'+record(c,'compat_statfs')+'\n'+record(a,'compat_statfs64')+'\n'+fn('put_compat_statfs')+'\n'+fn('put_compat_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==120&&sizeof(struct compat_statfs)==68&&sizeof(struct compat_statfs64)==96,"actual layout");
_Static_assert(__builtin_offsetof(struct compat_statfs,f_frsize)==8&&__builtin_offsetof(struct compat_statfs,f_bavail)==28&&__builtin_offsetof(struct compat_statfs64,f_blocks)==16&&__builtin_offsetof(struct compat_statfs64,f_spare)==72,"offsets");
'''
def transport(x):return struct.pack('<7Q2I7Q',*x)
def model(m,x):
 t,b,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,fl,*_=x;tr=lambda v:v&U32;n=68 if m==0 else 96
 if any(v>U32 for v in (b,fr)) or (m==0 and (any(v>U32 for v in (bl,bf,ba)) or any(v>U32 and v!=U64 for v in(fi,ff)))):return U64-74,b'\xa7'*n
 if m==0:return 0,struct.pack('<12I20x',*map(tr,(t,b,fr,bl,bf,fi,ff,ba,fs0,fs1,nl,fl)))
 return 0,struct.pack('<3I4x5Q4I24x',tr(t),tr(b),tr(fr),bl,bf,fi,ff,ba,fs0,fs1,tr(nl),tr(fl))
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for name,*_ in PROFILES:
  f=getattr(d,'native_linux_statfs_mips64el_'+name+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o

def invoke(f,m,x,il=120,ol=None):
 n=PROFILES[m][1];ol=n if ol is None else ol;i=C.create_string_buffer(b'\x51'*13+transport(x)+b'\x63'*16);o=C.create_string_buffer(b'\xa7'*128);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+n:]==ov[13+n:]
 if rc:assert v==ov
 return rc,v[13:13+n]
def cprog(c,rows,neg):
 fields=[]
 for i,(m,x) in enumerate(rows):
  rc,v=model(m,x);v=bytearray(v)
  if neg and i==0:v[0]^=1
  fields.append('{%d,%d,%d,{%s},{%s}},'%(m,-75 if rc else 0,len(v),','.join(str(v)+'ULL' for v in x),','.join(map(str,v))))
 return c+'\nstruct row{unsigned m;int rc;unsigned n;u64 x[16];unsigned char out[96];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
int main(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];const u64*x=r->x;struct kstatfs st;st.f_type=x[0];st.f_bsize=x[1];st.f_blocks=x[2];st.f_bfree=x[3];st.f_bavail=x[4];st.f_files=x[5];st.f_ffree=x[6];st.f_fsid.val[0]=x[7];st.f_fsid.val[1]=x[8];st.f_namelen=x[9];st.f_frsize=x[10];st.f_flags=x[11];for(unsigned j=0;j<4;j++)st.f_spare[j]=x[12+j];unsigned char out[112];for(unsigned j=0;j<112;j++)out[j]=0xa7;int rc=r->m?put_compat_statfs64((void*)out,&st):put_compat_statfs((void*)out,&st);if(rc!=r->rc)return 1;for(unsigned j=0;j<112;j++)if(out[j]!=(rc||j>=r->n?0xa7:r->out[j]))return 2;}return 0;}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--mips-lib',type=P.Path,required=True);p.add_argument('--qemu-mips64el',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();lib=a.mips_lib.resolve();emu=a.qemu_mips64el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-mips64el-compat-statfs-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2' and ident(emu.read_bytes())['sha256']=='34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149';source=(ROOT/'src/linux_mips64el_compat_statfs_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(642688);edge=(0,1,2**31-1,2**31,U32,U32+1,U64-1,U64,2**63,2**63-1);xs=[tuple([0]*16)]
 for k in range(16):
  for v in edge:x=[0]*16;x[k]=v&U32 if k in (7,8) else v;xs.append(tuple(x))
 for i in range(512):xs.append(tuple(rng.getrandbits(32 if k in (7,8) or (i%2 and k in (1,2,3,4,5,6,10)) else 64) for k in range(16)))
 rows=[(m,x) for m in (0,1) for x in xs];digest=H.sha256();guards=0;over=[0,0]
 for m,x in rows:
  rc,v=invoke(fs[m],m,x);assert (rc,v)==model(m,x);digest.update(struct.pack('<Q',rc)+v);over[m]+=int(bool(rc))
 for m,(_,n,_) in enumerate(PROFILES):
  for il,ol in [(0,n),(119,n),(121,n),(120,0),(120,n-1),(120,n+1)]:assert invoke(fs[m],m,xs[0],il,ol)[0]==U64-21;guards+=1
 refs={};flags=['-static','-B'+str(lib)+'/', '-L'+str(lib)];c=code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(c,rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'MIPS' in hdr and b'little endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,m,idx,val in [('compat32_oversize','cap:u64 = const() {"value":4294967295}','cap:u64 = const() {"value":4294967296}',0,1,U32+1),('compat64_oversize','cap:u64 = const() {"value":4294967295}','cap:u64 = const() {"value":4294967296}',1,10,U32+1),('sentinel','sentinel:bool = compare.eq(x,inf)','sentinel:bool = compare.eq(x,cap)',0,5,U64),('layout','inp8:usize = const() {"value":72}','inp8:usize = const() {"value":32}',0,10,1)]:
  pos=source.index(b'fn native_linux_statfs_mips64el_compat64_values_v1') if label=='compat64_oversize' else 0;mut=source[:pos]+source[pos:].replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);x=[0]*16;x[idx]=val;assert invoke(fm[m],m,x)!=model(m,x);mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'overflow_no_write':over,'guards':guards,'transcript_sha256':digest.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'libc':ident((lib/'libc.a').read_bytes()),'crt1':ident((lib/'crt1.o').read_bytes()),'physical_n64':'HOLD; genuine target C ELF64 QEMU-user only','live_fs':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'overflow_no_write':over,'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
