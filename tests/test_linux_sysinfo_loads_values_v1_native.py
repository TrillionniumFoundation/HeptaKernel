#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original supplied unsigned values only; no real load/system observation."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_sysinfo_loads_values_v1 import author
ERR=2**64-22
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 t=lambda p:(linux/p).read_text()
 s=t('kernel/sched/loadavg.c');m=re.search(r'^void get_avenrun\(.*?^}',s,re.M|re.S)
 assert m and 'get_avenrun(info->loads, 0, SI_LOAD_SHIFT - FSHIFT);' in t('kernel/sys.c')
 defs=[re.search(r'^#define '+n+r'\s+\d+',t(p),re.M).group() for n,p in [('FSHIFT','include/linux/sched/loadavg.h'),('SI_LOAD_SHIFT','include/uapi/linux/sysinfo.h')]]
 return '\n'.join(defs)+'''
_Static_assert(FSHIFT==11&&SI_LOAD_SHIFT==16,"original load shift");
static unsigned long avenrun[3]; /* private supplied fixture, not kernel state */
'''+m.group()+'''
static void copied(unsigned long *in, unsigned long *out,int sysinfo){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 if(sysinfo)get_avenrun(out,0,SI_LOAD_SHIFT-FSHIFT);else get_avenrun(out,in[3],(int)in[4]);
}
'''
def model(x,w):
 a,b,c,o,s=x;mask=(1<<w)-1
 return tuple((((i+o)&mask)<<s)&mask for i in (a,b,c))
def native(d,compiler,source,name,export):
 d.mkdir(parents=True,exist_ok=True);obj=d/(name+'.o');so=d/(name+'.so')
 obj.write_bytes(run([compiler],input=source,env={'PATH':''}));assert not run(['nm','-u',obj]).strip()
 run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,obj])
 f=getattr(C.CDLL(str(so)),export);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 return f,ident(obj.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,w,il=None,ol=None):
 n=w//8*3;il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+30));prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);assert bytes(i)==prior and bytes(o)[:13]==before[:13] and bytes(o)[13+n:]==before[13+n:]
 if rc:assert bytes(o)==before
 return rc,bytes(o)[13:13+n]
def cprog(c,rows,w,negative):
 lines=[]
 for i,(raw,sysinfo,expected) in enumerate(rows):
  val=bytearray(expected)
  if negative and i==0:val[0]^=1
  lines.append('{{%s},{%s},%d},'%(','.join(map(str,raw)),','.join(map(str,val)),sysinfo))
 n=w//8
 finish=('__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");' if w==32 else '__asm__ volatile("syscall"::"a"(60),"D"((long)r):"memory","rcx","r11");')
 return c+f'''
_Static_assert(sizeof(unsigned long)=={n},"real target long width");
struct row{{unsigned char in[{5*n}],out[{3*n}];int sysinfo;}};
static const struct row rows[]={{
'''+ '\n'.join(lines)+f'''
}};
static int evaluate(void){{for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){{unsigned long in[5],out[3];for(unsigned j=0;j<{5*n};j++)((unsigned char*)in)[j]=rows[i].in[j];copied(in,out,rows[i].sysinfo);for(unsigned j=0;j<{3*n};j++)if(((unsigned char*)out)[j]!=rows[i].out[j])return 2;}}return 0;}}
__attribute__((force_align_arg_pointer)) void _start(void){{int r=evaluate();{finish}__builtin_unreachable();}}
'''
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','qemu-i386','lp64-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
 lock=json.loads((ROOT/'compatibility/linux-sysinfo-loads-values-v1-source-lock.json').read_bytes())
 assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items())
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(qemu.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 peer=a.lp64_source.read_bytes();assert ident(peer)==lock['lp64_provider']['source']
 src=(ROOT/'src/linux_sysinfo_avenrun_ilp32_values_v1.hepta').read_bytes();assert author(peer).encode()==src
 refs={};stats={};c=original(a.linux_root)
 for w,source,export in ((32,src,'native_linux_sysinfo_avenrun_ilp32_values_v1'),(64,peer,'native_linux_sched_avenrun_values_lp64_v1')):
  prov=[native(d/('cold_'+i),compiler,source,str(w),export) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
  if w==64:assert prov[0][1]['sha256']==lock['lp64_provider']['object_sha256']
  rng=random.Random(11016+w);mask=(1<<w)-1;edge=(0,1,31,32,mask>>5,(mask>>5)+1,mask>>1,(mask>>1)+1,mask-1,mask)
  numbers=[((x,y,mask^x,0,5),1) for x in edge for y in edge]
  numbers += [((rng.getrandbits(w),rng.getrandbits(w),rng.getrandbits(w),0,5),1) for _ in range(256)]
  numbers += [((rng.getrandbits(w),rng.getrandbits(w),rng.getrandbits(w),rng.getrandbits(w),s),0) for s in range(w) for _ in range(8)]
  numbers += [((mask,0,1,1,s),0) for s in range(w)]
  fmt='<'+('I' if w==32 else 'Q');rows=[];sha=H.sha256();guards=0
  for x,fixed in numbers:
   raw=b''.join(struct.pack(fmt,v) for v in x)
   want=b''.join(struct.pack(fmt,v) for v in model(x,w));rows.append((raw,fixed,want));sha.update(want)
   for f,*_ in prov:assert invoke(f,raw,w)==(0,want)
  for f,*_ in prov:
   sample=rows[0][0];lens=(5*w//8,3*w//8)
   for il,ol in ((0,lens[1]),(lens[0]-1,lens[1]),(lens[0]+1,lens[1]),(lens[0],0),(lens[0],lens[1]-1),(lens[0],lens[1]+1)):
    assert invoke(f,sample,w,il,ol)[0]==ERR;guards+=1
   for bad in (w,w+1,mask):
    raw=b''.join(struct.pack(fmt,x) for x in (1,2,3,0,bad));assert invoke(f,raw,w)[0]==ERR;guards+=1
  for opt,neg in [('O0',False),('O2',False),('O2',True)]:
   label=f'{w}_{opt}'+('_negative' if neg else '');p=d/(label+'.c');out=d/label;p.write_text(cprog(c,rows,w,neg));run(['gcc',f'-m{w}','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',p,'-o',out]);hdr=run(['readelf','-Wh',out]);assert (f'ELF{w}'.encode() in hdr and b'little endian' in hdr)
   rc=S.run([str(qemu),str(out)] if w==32 else [str(out)]).returncode;assert rc==(2 if neg else 0)
   refs[label]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
  stats[str(w)]={'cases_per_provider':len(rows),'fixed_sysinfo_cases_per_provider':sum(f for _,f in numbers),'guards':guards,'transcript_sha256':sha.hexdigest(),'object':prov[0][1],'provider':prov[0][2]}
 mutants={}
 for label,old,new,x in [('shift_32','bound:u64 = const() {"value":31}','bound:u64 = const() {"value":32}',(1,2,3,0,32)),('offset_omitted','aadd:u64 = int.add.wrap(a,offsetv)','aadd:u64 = int.add.wrap(a,q0)',(1,2,3,4,5)),('wrong_output_width','width:u64 = const() {"value":4}','width:u64 = const() {"value":3}',(2**25,2**26,2**27,0,0))]:
  mut=src.replace(old.encode(),new.encode(),1 if label!='wrong_output_width' else 2);assert mut!=src
  f,obj,_=native(d,compiler,mut,label,'native_linux_sysinfo_avenrun_ilp32_values_v1');raw=struct.pack('<5I',*x)
  want=(ERR,b'\xa7'*12) if x[-1]>31 else (0,struct.pack('<3I',*model(x,32)))
  assert invoke(f,raw,32)!=want;mutants[label]=obj
 receipt={'status':'PASS','profiles':stats,'originals':refs,'mutants':mutants,'new_hia_exports':1,'physical_i386':'HOLD; real i386 C ELF under QEMU-user; native HIA x64','live_system_observation':False,'live_dispatch':False}
 (d/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:v['cases_per_provider'] for k,v in stats.items()}))
if __name__=='__main__':main()
