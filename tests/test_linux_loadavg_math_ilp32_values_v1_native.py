#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Original unsigned long 32-bit fixed-point scalar mathematical values only."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_loadavg_math_ilp32_v1 import author
U32=2**32-1;ERR=2**64-22
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 h=(linux/'include/linux/sched/loadavg.h').read_text();c=(linux/'kernel/sched/loadavg.c').read_text()
 defs=[re.search(r'^#define '+n+r'(?:\(x\))?\s+[^\n]+',h,re.M).group() for n in ('FSHIFT','FIXED_1','LOAD_INT','LOAD_FRAC')]
 calc=re.search(r'^static inline unsigned long\ncalc_load\(.*?^}',h,re.M|re.S).group()
 power=re.search(r'^static unsigned long\nfixed_power_int\(.*?^}',c,re.M|re.S).group()
 multi=re.search(r'^unsigned long\ncalc_load_n\(.*?^}',c,re.M|re.S).group()
 return '\n'.join(defs+[calc,power,multi])+'''
_Static_assert(sizeof(unsigned long)==4&&FSHIFT==11,"actual unsigned long 32 width");
static void values(const unsigned long*x,unsigned long*out){
 out[0]=fixed_power_int(x[1],(unsigned int)x[4],(unsigned int)x[3]);
 out[1]=fixed_power_int(x[1],FSHIFT,(unsigned int)x[3]);
 out[2]=calc_load(x[0],x[1],x[2]);
 out[3]=calc_load_n(x[0],x[1],x[2],(unsigned int)x[3]);
 out[4]=LOAD_INT(x[0]);out[5]=LOAD_FRAC(x[0]);
}
'''
def power(x,f,n,mask):
 ans=1<<f
 if not n:return ans
 half=1<<(f-1)
 while n:
  if n&1:ans=((ans*x+half)&mask)>>f
  n>>=1
  if n:x=((x*x+half)&mask)>>f
 return ans
def calc(load,exp,active,mask):
 v=(load*exp+active*((2048-exp)&mask))&mask
 if active>=load:v=(v+2047)&mask
 return v>>11
def model(x,w=32):
 l,e,a,n,f=x;mask=(1<<w)-1
 p=power(e,f,n,mask);q=power(e,11,n,mask)
 return (p,q,calc(l,e,a,mask),calc(l,q,a,mask),l>>11,((l&2047)*100)>>11)
def native(d,compiler,source,name,symbol):
 d.mkdir(parents=True,exist_ok=True);o=d/(name+'.o');so=d/(name+'.so');o.write_bytes(run([compiler],input=source,env={'PATH':''}));assert not run(['nm','-u',o]).strip()
 run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o]);f=getattr(C.CDLL(str(so)),symbol);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
 return f,ident(o.read_bytes()),ident(so.read_bytes())
def invoke(f,raw,n,il=None,ol=None):
 il=len(raw) if il is None else il;ol=n if ol is None else ol
 i=C.create_string_buffer(b'q'*13+raw+b'c'*16);o=C.create_string_buffer(b'\xa7'*(n+30));prior=bytes(i);before=bytes(o)
 rc=f(C.addressof(i)+13,il,C.addressof(o)+13,ol);assert bytes(i)==prior and bytes(o)[:13]==before[:13] and bytes(o)[13+n:]==before[13+n:]
 if rc:assert bytes(o)==before
 return rc,bytes(o)[13:13+n]
def cprog(c,rows,negative):
 lines=[]
 for i,x in enumerate(rows):
  out=list(model(x))
  if negative and i==0:out[0]^=1
  lines.append('{{%s},{%s}},'%(','.join(str(y)+'UL' for y in x),','.join(str(y)+'UL' for y in out)))
 return c+'''
struct row{unsigned long input[5],output[6];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){unsigned long out[6];values(rows[i].input,out);for(unsigned j=0;j<6;j++)if(out[j]!=rows[i].output[j])return 2;}return 0;}
__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','qemu-i386','lp64-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
 lock=json.loads((ROOT/'compatibility/linux-loadavg-math-ilp32-values-v1-source-lock.json').read_bytes())
 assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items())
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(qemu.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 peer=a.lp64_source.read_bytes();assert ident(peer)==lock['lp64_provider']['source'];src=(ROOT/'src/linux_loadavg_math_ilp32_values_v1.hepta').read_bytes();assert author(peer).encode()==src
 sym='native_linux_loadavg_math_ilp32_values_v1'
 prov=[native(d/('cold_'+i),compiler,src,'math',sym) for i in ('a','b')];assert prov[0][1:]==prov[1][1:]
 lp=native(d,compiler,peer,'lp64','native_linux_sched_loadavg_values_lp64_v1');assert lp[1]['sha256']==lock['lp64_provider']['object_sha256']
 rng=random.Random(32112048);edge=(0,1,1023,1024,1884,2014,2037,2047,2048,2049,2**21-1,2**21,2**31-1,2**31,U32-2047,U32-1,U32)
 rows=[(l,e,edge[(i+j)%len(edge)],n,f) for i,l in enumerate(edge) for j,e in enumerate(edge) for n,f in ((0,0),(1,1),(2,11),(31,31),(U32,16))]
 rows += [(rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32),rng.choice((0,1,2,31,32,63,U32,rng.getrandbits(32))),rng.randint(1,31)) for _ in range(1536)]
 # Exact unrounded count=0/frac=0, fraction=31, full-width multiply,
 # carry into the high word, conditional ceil and loop boundaries included.
 sha=H.sha256();divergences=0;guards=0
 for x in rows:
  raw=struct.pack('<5I',*x);want=struct.pack('<6I',*model(x));sha.update(want)
  for f,*_ in prov:assert invoke(f,raw,24)==(0,want)
  rc,wide=invoke(lp[0],struct.pack('<5Q',*x),48);assert rc==0 and struct.unpack('<6Q',wide)==model(x,64)
  divergences+=int(tuple(struct.unpack('<6Q',wide))!=model(x))
 assert divergences>0
 for f,*_ in prov:
  raw=struct.pack('<5I',*rows[0])
  for il,ol in ((0,24),(19,24),(21,24),(20,0),(20,23),(20,25)):
   assert invoke(f,raw,24,il,ol)[0]==ERR;guards+=1
  for n,frac in ((1,0),(0,32),(1,32),(1,U32)):
   assert invoke(f,struct.pack('<5I',1,2,3,n,frac),24)[0]==ERR;guards+=1
 refs={};c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');out=d/label;p.write_text(cprog(c,rows,neg));run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',p,'-o',out]);hdr=run(['readelf','-Wh',out]);assert b'ELF32' in hdr and b'Intel 80386' in hdr
  rc=S.run([str(qemu),str(out)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new in [('load_wrap','mask:u64 = const() {"value":4294967295}','mask:u64 = const() {"value":18446744073709551615}'),('ceil_wrap','mask_ceil:u64 = const() {"value":4294967295}','mask_ceil:u64 = const() {"value":18446744073709551615}'),('power_wrap','mask_prod:u64 = const() {"value":4294967295}','mask_prod:u64 = const() {"value":18446744073709551615}'),('power_round','rounded_wide:u64 = int.add.wrap(prod,half)','rounded_wide:u64 = int.add.wrap(prod,prod)'),('load_round','almost:u64 = const() {"value":2047}','almost:u64 = const() {"value":2046}')]:
  mut=src.replace(old.encode(),new.encode(),1);assert mut!=src;f,obj,_=native(d,compiler,mut,label,sym)
  witness=next((x for x in rows if invoke(f,struct.pack('<5I',*x),24)!=(0,struct.pack('<6I',*model(x)))),None)
  assert witness is not None,label;mutants[label]={'object':obj,'witness':witness}
 receipt={'status':'PASS','cases_per_provider':len(rows),'lp64_divergence_cases':divergences,'guards':guards,'mutants':mutants,'provider':prov[0][2],'object':prov[0][1],'peer_lp64_object':lp[1],'transcript_sha256':sha.hexdigest(),'originals':refs,'new_hia_exports':1,'scope':'supplied unsigned fixed-point mathematics only; no actual scheduler or system execution','physical_i386':'HOLD; actual i386 C ELF QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:receipt[k] for k in ('cases_per_provider','lp64_divergence_cases','guards','new_hia_exports')}))
if __name__=='__main__':main()
