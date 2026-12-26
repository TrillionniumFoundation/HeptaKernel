#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Raw unsigned integer encoding/decoding only. No device access or lookup."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_kdev_codec_values_v1 import author,PROFILES
U64=2**64-1;U32=2**32-1
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run(list(map(str,cmd)),check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def code(linux):
 s=(linux/'include/linux/kdev_t.h').read_text();t=(linux/'include/linux/types.h').read_text();assert 'typedef u32 __kernel_dev_t;' in t and 'typedef __kernel_dev_t\t\tdev_t;' in t
 macros='\n'.join(re.findall(r'^#define (?:MINORBITS|MINORMASK|MAJOR\(dev\)|MINOR\(dev\)|MKDEV\(ma,mi\)).*$',s,re.M));assert macros.count('\n')==4
 funcs=s[s.index('static __always_inline bool old_valid_dev'):s.rindex('#endif')]
 return '''typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef unsigned int dev_t;
typedef _Bool bool;
#define __always_inline inline
_Static_assert(sizeof(dev_t)==4,"dev_t");
'''+macros+'\n'+funcs+'''
u64 original(unsigned op,u64 x){switch(op){
case 0:return old_valid_dev((dev_t)x);
case 1:return old_encode_dev((dev_t)x);
case 2:return old_decode_dev((u16)x);
case 3:return new_encode_dev((dev_t)x);
case 4:return new_decode_dev((u32)x);
case 5:return huge_encode_dev((dev_t)x);
case 6:return huge_decode_dev(x);
case 7:return sysv_valid_dev((dev_t)x);
case 8:return sysv_encode_dev((dev_t)x);
case 9:return sysv_major((u32)x);
case 10:return sysv_minor((u32)x);
}return 0;}
'''
def model(m,x):
 if m==2:return ((x//256)*1048576)+(x%256)
 if m in (4,6):
  x=x%2**32;major=(x//256)%4096;mi=(x%256)+((x//2**20)*256);return major*1048576+mi
 if m==9:return (x//262144)%16384
 if m==10:return x%262144
 major=x//1048576;mi=x%1048576
 if m==0:return int(major<256 and mi<256)
 if m==1:return ((major*256)|mi)%65536
 if m in (3,5):return (mi%256)+major*256+(mi//256)*2**20
 if m==7:return int(major<16384 and mi<262144)
 if m==8:return (mi|(major*262144))%2**32
 raise AssertionError(m)
def native(build,compiler,source,label):
 o=build/(label+'.o');o.write_bytes(run([compiler],input=source,env={'PATH':''}));so=build/(label+'.so');run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);assert b'Advanced Micro Devices X86-64' in run(['readelf','-Wh',o]) and not run(['nm','-u',o]).strip();d=C.CDLL(str(so));fs=[]
 for name,*_ in PROFILES:
  f=getattr(d,'native_linux_kdev_'+name+'_values_v1');f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs.append(f)
 return fs,o
def invoke(f,m,x,il=None,ol=None):
 _,si,so,_=PROFILES[m];il=si if il is None else il;ol=so if ol is None else ol;i=C.create_string_buffer(b'\x71'*13+x.to_bytes(si,'little')+b'\x18'*16);o=C.create_string_buffer(b'\xa7'*48);iv,ov=bytes(i),bytes(o);rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);v=bytes(o);assert bytes(i)==iv and v[:13]==ov[:13] and v[13+so:]==ov[13+so:]
 if rc:assert v==ov
 return rc,int.from_bytes(v[13:13+so],'little')
def target_source(c,rows,neg):
 f=[]
 for i,(m,x) in enumerate(rows):
  y=model(m,x)
  if neg and i==0:y^=1
  f.append('{%d,%dULL,%dULL},'%(m,x,y))
 return c+'\nstruct row{unsigned m;u64 x,y;};\nstatic const struct row rows[]={\n'+'\n'.join(f)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++)if(original(rows[i].m,rows[i].x)!=rows[i].y)return 2;
for(unsigned x=0;x<65536;x++){u32 expected=(x/256)*1048576U+x%256;if(old_decode_dev((u16)x)!=expected||old_encode_dev(expected)!=x||!old_valid_dev(expected))return 3;}
return 0;}
void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);a=p.parse_args();a.build=a.build.resolve();a.build.mkdir(parents=True,exist_ok=True);a.compiler=a.compiler.resolve();a.qemu_i386=a.qemu_i386.resolve();lock=json.loads((ROOT/'compatibility/linux-kdev-codec-values-v1-source-lock.json').read_text());assert all(ident((a.linux_root/p).read_bytes())==v for p,v in lock['source'].items());assert ident(a.compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(a.qemu_i386.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443';source=(ROOT/'src/linux_kdev_codec_values_v1.hepta').read_bytes();assert source==author().encode();fs,o=native(a.build,a.compiler,source,'native');rng=random.Random(91871);rows=[];small=[];c=code(a.linux_root);refs={};ref=[]
 for opt in ('O0','O2'):
  src=a.build/('original_'+opt+'.c');so=a.build/('original_'+opt+'.so');src.write_text(c);run(['gcc','-m64','-'+opt,'-ffreestanding','-fno-builtin','-shared','-fPIC',src,'-o',so]);f=C.CDLL(str(so)).original;f.argtypes=[C.c_uint,C.c_uint64];f.restype=C.c_uint64;ref.append(f);refs[opt]={'source':ident(src.read_bytes()),'elf':ident(so.read_bytes())}
 edge=[0,1,255,256,257,65535,65536,262143,262144,262145,1048575,1048576,0x0ff000ff,0x10000100,U32-1,U32,U64-1,U64]
 for m,(_,si,so,_) in enumerate(PROFILES):
  vals=[x for x in edge if x<2**(si*8)]+[1<<k for k in range(si*8)]+[rng.getrandbits(si*8) for _ in range(1024)]
  small.extend((m,x) for x in vals);rows.extend((m,x) for x in vals)
  if m==2:rows.extend((m,x) for x in range(65536))
 dig=H.sha256();guards=0
 for m,x in rows:
  y=model(m,x);rc,v=invoke(fs[m],m,x);assert rc==0 and v==y
  assert all(f(m,x)==y for f in ref);dig.update(v.to_bytes(PROFILES[m][2],'little'))
 # Actual linked HIA pairs across domains; raw invalid encodings remain permitted, not silently canonicalized.
 for x in range(65536):
  rc,v=invoke(fs[2],2,x);assert rc==0 and invoke(fs[1],1,v)==(0,x) and invoke(fs[0],0,v)==(0,1)
 roundtrip=0
 for x in [0,U32]+[1<<k for k in range(32)]+[rng.getrandbits(32) for _ in range(4096)]:
  rc,v=invoke(fs[3],3,x);assert rc==0 and invoke(fs[4],4,v)==(0,x) and invoke(fs[5],5,x)==(0,v) and invoke(fs[6],6,v|(0xabcddcba<<32))==(0,x);roundtrip+=1
 for m,(_,si,so,_) in enumerate(PROFILES):
  for il,ol in [(0,so),(si-1,so),(si+1,so),(si,0),(si,so-1),(si,so+1)]:assert invoke(fs[m],m,0,il,ol)[0]==U64-21;guards+=1
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label='i386_'+opt+('_negative' if neg else '');src=a.build/(label+'.c');exe=a.build/label;src.write_text(target_source(c,small,neg));run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',src,'-o',exe]);assert b'Intel 80386' in run(['readelf','-Wh',exe]);rc=S.run([str(a.qemu_i386),str(exe)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(src.read_bytes()),'elf':ident(exe.read_bytes()),'rc':rc}
 mutants={}
 for label,fn,old,new,m,x in [('old_shift','kd_old_encode','eight:u64 = const() {"value":8}','eight:u64 = const() {"value":7}',1,1<<20),('new_high_minor','kd_new_encode','highmask:u64 = const() {"value":1048320}','highmask:u64 = const() {"value":1048064}',3,256),('sysv_minor_boundary','kd_sysv_valid','milimit:u64 = const() {"value":262144}','milimit:u64 = const() {"value":1048576}',7,262144),('sysv_major_width','kd_sysv_major','mask:u64 = const() {"value":16383}','mask:u64 = const() {"value":4095}',9,1<<30)]:
  pos=source.index(('fn '+fn+'(').encode());end=source.index(b'\nend',pos);mut=source[:pos]+source[pos:end].replace(old.encode(),new.encode(),1)+source[end:];assert mut!=source;fm,mo=native(a.build,a.compiler,mut,label);assert invoke(fm[m],m,x)!=(0,model(m,x));mutants[label]=ident(mo.read_bytes())
 result={'pure_original_helpers':len(PROFILES),'cases':len(rows),'old_decode_exhaustive':65536,'old_roundtrip':65536,'new_roundtrip':roundtrip,'guards':guards,'transcript_sha256':dig.hexdigest(),'native':ident(o.read_bytes()),'originals':refs,'mutants':mutants,'actual_device_access':False,'live_dispatch':False};(a.build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'cases':len(rows),'guards':guards,'roundtrip':roundtrip,'old_exhaustive':65536,'mutants':len(mutants)}))
if __name__=='__main__':main()
