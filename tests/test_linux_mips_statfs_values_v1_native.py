#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""MIPS64EL N64 public statfs value layout; no actual filesystem or syscall."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips_statfs_values_v1 import author
U64=2**64-1;U32=2**32-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 t=lambda p:(linux/p).read_text();s=t('fs/statfs.c');h=t('include/linux/statfs.h');a=t('arch/mips/include/uapi/asm/statfs.h');defs=t('arch/mips/include/uapi/asm/sgidefs.h');assert re.search(r'#define _MIPS_SIM_ABI64\s+3',defs);assert '_MIPS_SIM == _MIPS_SIM_ABI64' in a
 def record(z,n):return re.findall(r'^struct '+n+r' \{.*?^}[^\n]*;',z,re.M|re.S)
 def fn(n):return re.search(r'^static int '+n+r'\(.*?^}',s,re.M|re.S).group()
 native=record(a,'statfs');large=record(a,'statfs64');assert len(native)==1 and len(large)==2
 return '''typedef unsigned long long u64;
typedef struct {int val[2];} __kernel_fsid_t;
#define __user
#define EFAULT 14
#define EOVERFLOW 75
#ifndef __MIPSEL__
#error wrong target endian
#endif
_Static_assert(_MIPS_SIM==3&&sizeof(long)==8,"actual N64");
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_to_user copied
'''+record(h,'kstatfs')[0]+'\n'+native[0]+'\n'+large[1]+'\n'+fn('do_statfs_native')+'\n'+fn('do_statfs64')+'''
_Static_assert(sizeof(struct kstatfs)==120&&sizeof(struct statfs)==128&&sizeof(struct statfs64)==128,"layout");
_Static_assert(__builtin_offsetof(struct statfs,f_frsize)==16&&__builtin_offsetof(struct statfs,f_files)==40&&__builtin_offsetof(struct statfs,f_bavail)==56&&__builtin_offsetof(struct statfs,f_fsid)==64&&__builtin_offsetof(struct statfs,f_spare)==88,"order");
'''
def transport(x):return struct.pack('<7Q2I7Q',*x)
def model(x):
 typ,bs,bl,bf,ba,fi,ff,fs0,fs1,nl,fr,flags,*spare=x;return struct.pack('<8Q2I2Q40x',typ,bs,fr,bl,bf,fi,ff,ba,fs0,fs1,nl,flags)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert not run(['nm','-u',o]).strip() and b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]);f=C.CDLL(str(so)).native_linux_statfs_mips64el_values_v1;f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;return f,o

def invoke(f,x,il=120,ol=128):
 i=C.create_string_buffer(b'\x71'*13+transport(x)+b'\x44'*16);o=C.create_string_buffer(b'\xa7'*160);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and ov[:13]==v[:13] and ov[141:]==v[141:]
 if rc:assert v==ov
 return rc,v[13:141]
def cprog(code,rows,negative):
 result=[]
 for i,x in enumerate(rows):
  v=bytearray(model(x))
  if negative and i==0:v[0]^=1
  result.append('{{%s},{%s}},'%(','.join(str(v)+'ULL' for v in x),','.join(map(str,v))))
 return code+'\nstruct row{u64 x[16];unsigned char output[128];};\nstatic const struct row rows[]={\n'+'\n'.join(result)+'''
};
static int compare(const struct row*r,struct kstatfs*st,int large){unsigned char out[144];for(unsigned i=0;i<144;i++)out[i]=0xa7;int rc=large?do_statfs64(st,(void*)out):do_statfs_native(st,(void*)out);if(rc)return 1;for(unsigned j=0;j<144;j++)if(out[j]!=(j<128?r->output[j]:0xa7))return 2;return 0;}
int main(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];const u64*x=r->x;struct kstatfs st;st.f_type=x[0];st.f_bsize=x[1];st.f_blocks=x[2];st.f_bfree=x[3];st.f_bavail=x[4];st.f_files=x[5];st.f_ffree=x[6];st.f_fsid.val[0]=x[7];st.f_fsid.val[1]=x[8];st.f_namelen=x[9];st.f_frsize=x[10];st.f_flags=x[11];for(unsigned j=0;j<4;j++)st.f_spare[j]=x[12+j];int rc=compare(r,&st,0);if(rc)return rc;rc=compare(r,&st,1);if(rc)return rc;}return 0;}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--mips-lib',type=P.Path,required=True);p.add_argument('--qemu-mips64el',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();lib=a.mips_lib.resolve();emu=a.qemu_mips64el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'))
 lock=json.loads((ROOT/'compatibility/linux-mips-statfs-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';assert ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2';assert ident(emu.read_bytes())['sha256']=='34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149';source=(ROOT/'src/linux_mips_statfs_values_v1.hepta').read_bytes();assert source==author().encode();f,o=native(a.build,a.compiler,source,'native');rng=random.Random(89104);edge=(0,1,U32,U32+1,U64-1,U64,2**63,2**63-1,0x102030405060708);rows=[tuple([0]*16)]
 for k in range(16):
  for v in edge:x=[0]*16;x[k]=v&U32 if k in (7,8) else v;rows.append(tuple(x))
 for _ in range(1024):rows.append(tuple(rng.getrandbits(32 if k in (7,8) else 64) for k in range(16)))
 dig=H.sha256()
 for x in rows:
  rc,v=invoke(f,x);assert rc==0 and v==model(x);dig.update(v)
 guards=0
 for il,ol in [(0,128),(119,128),(121,128),(120,0),(120,127),(120,129)]:assert invoke(f,rows[0],il,ol)[0]==U64-21;guards+=1
 ref={};flags=['-static','-B'+str(lib)+'/', '-L'+str(lib)]
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(original(a.linux_root),rows,neg));run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'MIPS' in hdr and b'little endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);ref[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,idx in [('frsize_order','inp16:usize = const() {"value":72}','inp16:usize = const() {"value":16}',10),('bavail_order','inp56:usize = const() {"value":32}','inp56:usize = const() {"value":40}',4),('spare','empty:u8 = const() {"value":0}','empty:u8 = const() {"value":1}',0)]:
  mut=source.replace(old.encode(),new.encode(),1);assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);x=[0]*16;x[idx]=1;assert invoke(fm,x)!=(0,model(x));mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'guards':guards,'transcript_sha256':dig.hexdigest(),'native':ident(o.read_bytes()),'mutants':mutants,'originals':ref,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'libc':ident((lib/'libc.a').read_bytes()),'crt1':ident((lib/'crt1.o').read_bytes()),'physical_mips':'HOLD (real C target ELF64 N64 under QEMU-user only)','live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
