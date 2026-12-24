#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Copied MIPS64EL public termio/termios records only, no actual terminal or ioctl."""
import argparse,ctypes as C,hashlib as H,json,os,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_mips_termio_values_v1 import author,PROFILES
U64=2**64-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 t=lambda p:(linux/p).read_text();a=t('arch/mips/include/uapi/asm/termios.h');b=t('arch/mips/include/uapi/asm/termbits.h');c=t('include/uapi/asm-generic/termbits-common.h');s=t('drivers/tty/tty_ioctl.c');assert '#define TCGETS2' in t('arch/mips/include/uapi/asm/ioctls.h');assert re.search(r'#define NCC\s+8',a) and re.search(r'#define NCCS\s+23',b) and 'typedef unsigned char\tcc_t;' in c and 'typedef unsigned int\tspeed_t;' in c
 def record(z,n):return re.search(r'^struct '+n+r' \{.*?^};',z,re.M|re.S).group()
 def fn(n):return re.search(r'^__weak int '+n+r'\(.*?^}',s,re.M|re.S).group()
 return '''typedef unsigned int tcflag_t;
typedef unsigned char cc_t;
typedef unsigned int speed_t;
#define NCC 8
#define NCCS 23
#ifndef __MIPSEL__
#error wrong target
#endif
_Static_assert(_MIPS_SIM==3&&sizeof(long)==8,"N64");
#define __user
#define __weak
#define EFAULT 14
static void *memset(void*d,int v,unsigned long n){unsigned char*a=d;for(unsigned long i=0;i<n;i++)a[i]=(unsigned char)v;return d;}
static void *memcpy(void*d,const void*s,unsigned long n){unsigned char*a=d;const unsigned char*b=s;for(unsigned long i=0;i<n;i++)a[i]=b[i];return d;}
static int copied(void*d,const void*s,unsigned long n){memcpy(d,s,n);return 0;}
#define copy_from_user copied
#define copy_to_user copied
'''+record(a,'termio')+'\n'+'\n'.join(record(b,n) for n in ('termios','termios2','ktermios'))+'\n'+'\n'.join(fn(n) for n in ('user_termio_to_kernel_termios','kernel_termios_to_user_termio','user_termios_to_kernel_termios','kernel_termios_to_user_termios','user_termios_to_kernel_termios_1','kernel_termios_to_user_termios_1'))+'''
_Static_assert(sizeof(struct termio)==32&&sizeof(struct termios)==40&&sizeof(struct termios2)==48&&sizeof(struct ktermios)==48,"size");
_Static_assert(__builtin_offsetof(struct termio,c_line)==8&&__builtin_offsetof(struct termio,c_cc)==9&&__builtin_offsetof(struct ktermios,c_line)==16&&__builtin_offsetof(struct ktermios,c_cc)==17&&__builtin_offsetof(struct ktermios,c_ispeed)==40,"offset");
int original(unsigned mode,const unsigned char*i,void*out){struct ktermios k;int rc;
if(mode==0){memcpy(&k,i+32,48);rc=user_termio_to_kernel_termios(&k,(void*)i);if(!rc)memcpy(out,&k,48);return rc;}
if(mode==2){memcpy(&k,i+40,48);rc=user_termios_to_kernel_termios_1(&k,(void*)i);if(!rc)memcpy(out,&k,48);return rc;}
if(mode==4){struct termios2 temp;rc=user_termios_to_kernel_termios(&k,(void*)i);if(rc)return rc;for(unsigned j=0;j<48;j++)if(((unsigned char*)&k)[j]!=i[j])return 3;rc=kernel_termios_to_user_termios(&temp,&k);if(!rc)memcpy(out,&temp,48);return rc;}
memcpy(&k,i,48);if(mode==1)return kernel_termios_to_user_termio(out,&k);return kernel_termios_to_user_termios_1(out,&k);}
'''
def model(m,d):
 if m==0:
  old=d[:32];k=bytearray(d[32:]);a=struct.unpack_from('<4H',old);prior=struct.unpack_from('<4I',k);struct.pack_into('<4I',k,0,*[(x&0xffff0000)|y for x,y in zip(prior,a)]);k[16]=old[8];k[17:25]=old[9:17];return bytes(k)
 if m==1:
  return struct.pack('<4H',*[x&65535 for x in struct.unpack_from('<4I',d)])+d[16:25]+b'\0'*15
 if m==2:return d[:40]+d[80:88]
 if m==3:return d[:40]
 return d

def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for p,*_ in PROFILES:
  f=getattr(d,'native_linux_mips_'+p+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o

def invoke(f,m,d,il=None,ol=None):
 _,si,so,_=PROFILES[m];il=si if il is None else il;ol=so if ol is None else ol;i=C.create_string_buffer(b'\x12'*13+d+b'\x96'*32);o=C.create_string_buffer(b'\xa7'*80);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and ov[:13]==v[:13] and ov[13+so:]==v[13+so:]
 if rc:assert v==ov
 return rc,v[13:13+so]
def cprog(code,rows,neg,elf32):
 fields=[]
 for i,(m,d) in enumerate(rows):
  v=bytearray(model(m,d))
  if neg and i==0:v[0]^=1
  fields.append('{%d,%d,{%s},{%s}},'%(m,len(v),','.join(map(str,d)),','.join(map(str,v))))
 return code+'\nstruct row{unsigned m,n;unsigned char input[88],output[48];};\nstatic const struct row rows[]={\n'+'\n'.join(fields)+'''
};
static int eval(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){const struct row*r=&rows[i];unsigned char out[64];for(unsigned j=0;j<64;j++)out[j]=0xa7;if(original(r->m,r->input,out))return 1;for(unsigned j=0;j<64;j++)if(out[j]!=(j<r->n?r->output[j]:0xa7))return 2;}return 0;}
'''+('void _start(void){int r=eval();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}\n' if elf32 else 'int main(void){return eval();}\n')
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--mips-lib',type=P.Path,required=True);p.add_argument('--qemu-mips64el',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();root=a.mips_root.resolve();lib=a.mips_lib.resolve();emu=a.qemu_mips64el.resolve();gcc=root/'usr/bin/mips64el-linux-gnuabi64-gcc-14';env=dict(os.environ,PATH=str(root/'usr/bin')+':'+os.environ['PATH'],LD_LIBRARY_PATH=str(root/'usr/lib/x86_64-linux-gnu'));lock=json.loads((ROOT/'compatibility/linux-mips-termio-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(emu.read_bytes())['sha256']=='34b47fcbaecc5c9cecc9293e097f61d8773c2d8b2578d06692494cc5a04ed149' and ident(gcc.read_bytes())['sha256']=='2ef99b32c7094f595b9e07b77d8207b3522a63cc4c1a2c73d353d04fd8f722c2';source=(ROOT/'src/linux_mips_termio_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(20818);rows=[]
 for m,(_,si,so,_) in enumerate(PROFILES):
  for b in (0,1,127,128,255):rows.append((m,bytes([b])*si))
  for k in range(si):
   for v in (128,255):d=bytearray(si);d[k]=v;rows.append((m,bytes(d)))
  for i in range(256):rows.append((m,rng.randbytes(si)))
 d=H.sha256();guards=0
 for m,raw in rows:
  rc,v=invoke(fs[m],m,raw);assert rc==0 and v==model(m,raw);d.update(v)
 for m,(_,si,so,_) in enumerate(PROFILES):
  for il,ol in [(0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)]:assert invoke(fs[m],m,bytes(si),il,ol)[0]==U64-21;guards+=1
 ref={};c=code(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label='mips_'+opt+('_neg' if neg else '');src=a.build/(label+'.c');obj=a.build/(label+'.o');exe=a.build/label;src.write_text(cprog(c,rows,neg,False));flags=['-static','-B'+str(lib)+'/', '-L'+str(lib)];run([gcc,'-'+opt,'-ffreestanding','-fno-builtin',*flags,'-c',src,'-o',obj],env=env);run([gcc,*flags,obj,'-o',exe],env=env);hdr=run(['readelf','-Wh',exe]);assert b'ELF64' in hdr and b'MIPS' in hdr and b'little endian' in hdr;rc=S.run([str(emu),str(exe)]).returncode;assert rc==(2 if neg else 0);ref[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,m,raw in [('high16','inp2:usize = const() {"value":34}','inp2:usize = const() {"value":2}',0,bytes(32)+bytes([255])*48),('tail_preserve','inp25:usize = const() {"value":57}','inp25:usize = const() {"value":17}',0,bytes(32)+bytes([255])*48),('padding','empty:u8 = const() {"value":0}','empty:u8 = const() {"value":1}',1,bytes(48)),('speed_preserve','inp40:usize = const() {"value":80}','inp40:usize = const() {"value":40}',2,bytes(80)+bytes([255])*8)]:
  if label=='padding':
   pos=source.index(b'fn native_linux_mips_termio_export_values_v1');mut=source[:pos]+source[pos:].replace(old.encode(),new.encode(),1)
  elif label=='speed_preserve':
   pos=source.index(b'fn native_linux_mips_termios_ingest_values_v1');mut=source[:pos]+source[pos:].replace(old.encode(),new.encode(),1)
  else:mut=source.replace(old.encode(),new.encode(),1)
  assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm[m],m,raw)!=(0,model(m,raw));mutants[label]=ident(mo.read_bytes())
 result={'cases':len(rows),'guards':guards,'transcript_sha256':d.hexdigest(),'native':ident(o.read_bytes()),'originals':ref,'mutants':mutants,'compiler':ident(gcc.read_bytes()),'qemu':ident(emu.read_bytes()),'libc':ident((lib/'libc.a').read_bytes()),'crt1':ident((lib/'crt1.o').read_bytes()),'physical_mips':'HOLD; actual target C ELF64 under QEMU only','live_device':False,'live_ioctl':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'mutants':len(mutants)}))
if __name__=='__main__':main()
