#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual i386 original C numeric loadavg fields, using only supplied values."""
import argparse,ctypes as C,hashlib as H,json,pathlib as P,random,re,struct,subprocess as S,sys
ROOT=P.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
from author_linux_loadavg_fields_ilp32_v1 import author
U32=2**32-1;ERR=2**64-22
def ident(b):return {'bytes':len(b),'sha256':H.sha256(b).hexdigest(),'git_blob_sha1':H.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def run(cmd,**kw):return S.run([str(x) for x in cmd],check=True,stdout=S.PIPE,stderr=S.PIPE,**kw).stdout
def original(linux):
 t=lambda p:(linux/p).read_text()
 s=t('kernel/sched/loadavg.c');m=re.search(r'^void get_avenrun\(.*?^}',s,re.M|re.S)
 p=t('fs/proc/loadavg.c');assert m and 'get_avenrun(avnrun, FIXED_1/200, 0);' in p
 h=t('include/linux/sched/loadavg.h')
 defs=[re.search(r'^#define '+n+r'(?:\(x\))?\s+[^\n]+',h,re.M).group() for n in ('FSHIFT','FIXED_1','LOAD_INT','LOAD_FRAC')]
 fields=re.findall(r'LOAD_(?:INT|FRAC)\(avnrun\[[012]\]\)',p);assert len(fields)==6
 return '\n'.join(defs)+'''
_Static_assert(sizeof(unsigned long)==4&&FSHIFT==11&&FIXED_1/200==10,"ILP32 and original display constants");
static unsigned long avenrun[3]; /* private supplied values only */
'''+m.group()+'''
static void fields(const unsigned long *in,unsigned long *out){
 for(int i=0;i<3;i++)avenrun[i]=in[i];
 unsigned long avnrun[3];get_avenrun(avnrun,FIXED_1/200,0);
'''+ '\n'.join(f' out[{i}]={expr};' for i,expr in enumerate(fields))+'\n}\n'
def fields(x):
 return tuple(v for y in x for v in (y>>11, ((y&2047)*100)>>11))
def model(x):return fields(tuple((y+10)&U32 for y in x))
def native(d,compiler,source,name,symbol):
 d.mkdir(parents=True,exist_ok=True);o=d/(name+'.o');so=d/(name+'.so')
 o.write_bytes(run([compiler],input=source,env={'PATH':''}));assert not run(['nm','-u',o]).strip()
 run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o])
 f=getattr(C.CDLL(str(so)),symbol);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64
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
struct row{unsigned long input[3],output[6];};
static const struct row rows[]={
'''+ '\n'.join(lines)+'''
};
static int evaluate(void){for(unsigned i=0;i<sizeof(rows)/sizeof(rows[0]);i++){unsigned long out[6];fields(rows[i].input,out);for(unsigned j=0;j<6;j++)if(out[j]!=rows[i].output[j])return 2;}return 0;}
__attribute__((force_align_arg_pointer)) void _start(void){int r=evaluate();__asm__ volatile("int $0x80"::"a"(1),"b"(r):"memory");__builtin_unreachable();}
'''
def main():
 p=argparse.ArgumentParser()
 for x in ('linux-root','build','compiler','qemu-i386','lp64-source','avenrun-source'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();d=a.build.resolve();d.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
 lock=json.loads((ROOT/'compatibility/linux-loadavg-fields-ilp32-values-v1-source-lock.json').read_bytes())
 assert all(ident((a.linux_root/p).read_bytes())==i for p,i in lock['source'].items())
 assert ident(compiler.read_bytes())['sha256']=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07' and ident(qemu.read_bytes())['sha256']=='3378bb95493e33dc6cb215a8d89c4aeb58d12201b817413a4c0449ffa5abb443'
 peer=a.lp64_source.read_bytes();av=a.avenrun_source.read_bytes()
 assert ident(peer)==lock['lp64_provider']['source'] and ident(av)==lock['prior_ilp32_avenrun_provider']['source']
 src=(ROOT/'src/linux_loadavg_fields_ilp32_values_v1.hepta').read_bytes();assert author(peer).encode()==src
 symbol='native_linux_loadavg_fields_ilp32_values_v1'
 providers=[native(d/('cold_'+i),compiler,src,'fields',symbol) for i in ('a','b')];assert providers[0][1:]==providers[1][1:]
 avprovider=native(d,compiler,av,'avenrun','native_linux_sysinfo_avenrun_ilp32_values_v1');assert avprovider[1]['sha256']==lock['prior_ilp32_avenrun_provider']['object_sha256']
 lp=native(d,compiler,peer,'lp64','native_linux_sched_loadavg_fields_lp64_v1');assert lp[1]['sha256']==lock['lp64_provider']['object_sha256']
 rng=random.Random(204810);edges=(0,1,9,10,2037,2038,2047,2048,2**31-1,2**31,U32-11,U32-10,U32-9,U32-1,U32)
 rows=[(x,edges[(i+1)%len(edges)],edges[(i+2)%len(edges)]) for i,x in enumerate(edges)]
 rows += [(2048+i,4096+((i*3)&2047),U32-((i*5)&2047)) for i in range(2048)]
 rows += [(rng.getrandbits(32),rng.getrandbits(32),rng.getrandbits(32)) for _ in range(512)]
 sha=H.sha256();guards=0;wrapped=0;lp_diff=0
 for x in rows:
  raw=struct.pack('<3I',*x);want=struct.pack('<6I',*model(x));sha.update(want)
  for f,*_ in providers:assert invoke(f,raw,24)==(0,want)
  rc,rounded=invoke(avprovider[0],struct.pack('<5I',*x,10,0),12)
  assert rc==0 and fields(struct.unpack('<3I',rounded))==model(x)
  wrapped+=int(any(v>U32-10 for v in x))
  rc,wide=invoke(lp[0],struct.pack('<3Q',*x),48);assert rc==0
  lp_diff+=int(struct.unpack('<6Q',wide)!=model(x))
 assert lp_diff==wrapped>0
 for f,*_ in providers:
  for il,ol in ((0,24),(11,24),(13,24),(12,0),(12,23),(12,25)):
   assert invoke(f,struct.pack('<3I',*rows[0]),24,il,ol)[0]==ERR;guards+=1
 refs={};c=original(a.linux_root)
 for opt,neg in [('O0',False),('O2',False),('O2',True)]:
  label=opt+('_negative' if neg else '');p=d/(label+'.c');out=d/label;p.write_text(cprog(c,rows,neg));run(['gcc','-m32','-'+opt,'-ffreestanding','-fno-builtin','-fno-pie','-fno-stack-protector','-nostdlib','-static','-Wl,-e,_start',p,'-o',out]);hdr=run(['readelf','-Wh',out]);assert b'ELF32' in hdr and b'Intel 80386' in hdr and b'little endian' in hdr
  rc=S.run([str(qemu),str(out)]).returncode;assert rc==(2 if neg else 0);refs[label]={'source':ident(p.read_bytes()),'elf':ident(out.read_bytes()),'rc':rc}
 mutants={}
 for label,old,new,x in [('wrong_round','rounding:u64 = const() {"value":10}','rounding:u64 = const() {"value":9}',(2038,2038,2038)),('no_word_wrap','wrapmask:u64 = const() {"value":4294967295}','wrapmask:u64 = const() {"value":18446744073709551615}',(U32,0,1)),('wrong_fraction','hundred:u64 = const() {"value":100}','hundred:u64 = const() {"value":99}',(2037,0,1)),('wrong_shift','shift:u64 = const() {"value":11}','shift:u64 = const() {"value":10}',(2048,4096,8192))]:
  mut=src.replace(old.encode(),new.encode(),1);assert mut!=src
  f,obj,_=native(d,compiler,mut,label,symbol);assert invoke(f,struct.pack('<3I',*x),24)!=(0,struct.pack('<6I',*model(x)));mutants[label]=obj
 receipt={'status':'PASS','cases_per_provider':len(rows),'full_residue_sweep_per_lane':2048,'wrap_cases':wrapped,'lp64_divergence_cases':lp_diff,'guards':guards,'mutants':mutants,'provider':providers[0][2],'object':providers[0][1],'prior_avenrun_object':avprovider[1],'peer_lp64_object':lp[1],'transcript_sha256':sha.hexdigest(),'originals':refs,'new_hia_exports':1,'scope':'ordinary supplied numeric fields; no actual load observation, process identity, formatting or proc path access','physical_i386':'HOLD; actual i386 C ELF QEMU-user, HIA x64'}
 (d/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({k:receipt[k] for k in ('cases_per_provider','wrap_cases','guards','new_hia_exports')}))
if __name__=='__main__':main()
