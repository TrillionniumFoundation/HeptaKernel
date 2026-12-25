#!/usr/bin/env python3
"""Independent C/Python bounded metadata-shape oracle; input bytes never loaded or executed."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];F=R/'tests/fixtures/hia_neutral_elf32_section_shape_v1';NAME='native_hia_neutral_elf32_section_shape_v1'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw).stdout
HDR=struct.Struct('<16sHHIIIIIHHHHHH');SH=struct.Struct('<10I')
IDENT=b'\x7fELF\x01\x01\x01'+bytes(9)
def oracle(b):
 if not 52<=len(b)<=2048:return 0
 ident,ty,m,ver,entry,ph,t,flags,eh,pe,pn,se,n,s=HDR.unpack_from(b)
 if (ident,ty,m,ver,entry,ph,flags,eh,pe,pn,se)!=(IDENT,1,3,1,0,0,0,52,0,0,40) or not(52<=t and t%4==0 and 2<=n<=16 and 0<s<n and t+40*n<=len(b)):return 0
 a=[SH.unpack_from(b,t+40*i) for i in range(n)]
 if any(a[0]):return 0
 ranges=[]
 for name,kind,fl,addr,off,z,link,info,al,ent in a[1:]:
  if addr or off<52 or off+z>len(b) or al not in (0,1,2,4,8,16,32,64) or al and off%al:return 0
  if z:ranges.append((off,off+z))
  if kind==1:
   if fl not in (0,1,2,3,4,6) or link or info or ent:return 0
  elif kind==3:
   if fl or not z or link or info or ent or b[off] or b[off+z-1]:return 0
  elif kind==2:
   if fl or not 0<link<n or a[link][1]!=3 or ent!=16 or z%16 or not 0<=info<=z//16:return 0
  elif kind==9:
   if fl or not 0<link<n or a[link][1]!=2 or not 0<info<n or a[info][1]!=1 or ent!=8 or z%8:return 0
  else:return 0
 ranges.append((t,t+40*n));ranges.sort()
 if any(a1>b0 for (_,a1),(b0,_) in zip(ranges,ranges[1:])):return 0
 return int(a[s][1]==3 and a[s][5]>=2 and all(0<x[0]<a[s][5] for x in a[1:]))
def make(n,front,seed,tail=0):
 rng=random.Random(seed);data=bytearray(52+40*n if front else 52);tbl=52 if front else None;a=[(0,)*10];names=b'\0x\0';spec=[(3,0,names,0,0,1,0)]
 if n>=5:spec.extend([(1,6,bytes(rng.randrange(256) for _ in range(4)),0,0,4,0),(2,0,bytes(16),1,1,4,16),(9,0,bytes(8),3,2,4,8)])
 while len(spec)<n-1:
  al=rng.choice([0,1,2,4,8,16,32,64]);spec.append((1,rng.choice([0,1,2,3,4,6]),rng.randbytes(rng.randrange(0,17)),0,0,al,0))
 for kind,fl,payload,link,info,al,ent in spec:
  while al and len(data)%al:data.append(rng.randrange(256))
  off=len(data);data.extend(payload);a.append((1,kind,fl,0,off,len(payload),link,info,al,ent))
 if not front:
  while len(data)%4:data.append(0)
  tbl=len(data);data.extend(bytes(40*n))
 data[:52]=HDR.pack(IDENT,1,3,1,0,0,tbl,0,52,0,0,40,n,1)
 for i,row in enumerate(a):SH.pack_into(data,tbl+40*i,*row)
 if tail:data.extend(bytes(tail-len(data)))
 assert oracle(data)==1,(n,front,seed,len(data));return bytes(data)
def corpus():
 rng=random.Random(20261224);rows=[]
 def add(k,b):rows.append((k,bytes(b)))
 for n in range(2,17):
  for front in (0,1):
   for seed in range(12):add('valid',make(n,front,seed,2048 if seed==11 else 0))
 # Fixed independent field mutations, not treated as executable object.
 base=make(5,False,1);t=HDR.unpack_from(base)[6]
 for pos,width in [(0,1),(4,1),(5,1),(6,1),(7,1),(8,1),(12,1),(16,2),(18,2),(20,4),(24,4),(28,4),(32,4),(36,4),(40,2),(42,2),(44,2),(46,2),(48,2),(50,2)]:
  for value in [0,1,2,3,4,16,17,51,52,2048,65535,2**32-1]:
   d=bytearray(base);d[pos:pos+width]=(value&((1<<(8*width))-1)).to_bytes(width,'little');add('header',d)
 for section in range(5):
  for f in range(10):
   for v in [0,1,2,3,4,5,6,7,8,9,16,17,32,64,65,128,1024,2048,2**32-1]:
    d=bytearray(base);struct.pack_into('<I',d,t+40*section+4*f,v);add('section',d)
 for n in range(len(base)+1):
  add('truncation',base[:n])
 for pos in range(len(base)):
  for bit in range(8):
   d=bytearray(base);d[pos]^=1<<bit;add('single_bit',d)
 for i in range(1024):
  d=bytearray(make(rng.randrange(2,17),rng.randrange(2),rng.randrange(10000)))
  for j in range(1+rng.randrange(8)):d[rng.randrange(len(d))]=rng.randrange(256)
  add('multi_mutation',d)
 for n in [0,1,4,51,52,2047,2048,2049,4096]:add('arbitrary_length',rng.randbytes(n))
 return rows
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--report',type=Path,required=True);p.add_argument('--source',type=Path,default=R/'src/hia_neutral_elf32_section_shape_v1.hepta');p.add_argument('--skip-guard',action='store_true');a=p.parse_args()
 assert sha(a.compiler.read_bytes())==COMP
 src=a.source.read_bytes();rows=corpus();records=hashlib.sha256();classes={};obj=run(a.compiler,input=src,env={'PATH':''});assert obj==run(a.compiler,input=src,env={'PATH':''})
 with tempfile.TemporaryDirectory(dir=a.report.parent) as tmp:
  d=Path(tmp);(d/'m.o').write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'m.o','-o',d/'m.so')
  assert not run('nm','-u',d/'m.so').strip() and b'There are no relocations' in run('readelf','-Wr',d/'m.so')
  libs=[];fs=[]
  for name,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
   run('cc','-shared','-fPIC',*opts,F/'oracle.c','-o',d/(name+'.so'));lib=C.CDLL(str(d/(name+'.so')));libs.append(lib);fs.append(lib.shape_c)
  lib=C.CDLL(str(d/'m.so'));f=getattr(lib,NAME)
  for fn in [f,*fs]:fn.argtypes=[C.c_void_p,C.c_uint64];fn.restype=C.c_uint64
  for tag,b in rows:
   want=oracle(b);buf=C.create_string_buffer(b or b'\0');before=bytes(buf)
   actual=[int(fn(buf,len(b))) for fn in [f,*fs]];assert actual==[want]*4,(tag,b.hex(),want,actual)
   assert bytes(buf)==before
   counts=classes.setdefault(tag,[0,0]);counts[want]+=1;records.update(struct.pack('<IB',len(b),want)+b)
  assert all(fn(None,0)==0 for fn in [f,*fs])
  # Real wrong checker mutation: magic accepted as inverted fixed constant, valid fixture rejected.
  needle=b'{"value":1179403647}';assert src.count(needle)==1
  wrong=run(a.compiler,input=src.replace(needle,b'{"value":1179403646}'),env={'PATH':''});(d/'bad.o').write_bytes(wrong);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'bad.o','-o',d/'bad.so')
  wl=C.CDLL(str(d/'bad.so'));wf=getattr(wl,NAME);wf.argtypes=f.argtypes;wf.restype=f.restype
  b=make(5,0,1);w=C.create_string_buffer(b);assert f(w,len(b))==1 and wf(w,len(b))==0;mut=bytearray(b);mut[0]^=1;w=C.create_string_buffer(bytes(mut));assert f(w,len(mut))==0 and wf(w,len(mut))==1
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
  spec=importlib.util.spec_from_file_location('dec',dec);sm=importlib.util.module_from_spec(spec);spec.loader.exec_module(sm);sm.NAMES={NAME}
  try:stack=sm.analyze(d/'m.so',src.count(b'\nfn '))
  except (AssertionError,ValueError,IndexError,subprocess.CalledProcessError) as e:stack={'status':'STATIC_ANALYSIS_HOLD','reason':str(e)}
  guard={'status':'NOT_RUN'}
  if not a.skip_guard:
   # Anonymous independent guard fixture uses fixed bytes and no object loader.
   bb=make(16,1,3,2048);(d/'sample.inc').write_text(','.join(map(str,bb)))
   run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),F/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:m.so','-o',d/'guard')
   z=subprocess.run([str(d/'guard')],stdout=subprocess.PIPE,stderr=subprocess.PIPE)
   guard={'exit':z.returncode,'stderr':z.stderr.decode(),'stdout':z.stdout.decode()}
   if z.returncode==0:guard=json.loads(z.stdout)
  rep={'scope':'Anonymous supplied ELF32 little-endian ET_REL i386 metadata shape, 52..2048 bytes, 2..16 section records, whitelist PROGBITS/STRTAB/SYMTAB/REL, no parsing or executing payload, no actual ELF loader, no arbitrary admission, no kernel/production. Symbol and relocation contents not validated.','source_sha256':sha(src),'object_sha256':sha(obj),'object_bytes':len(obj),'compiler_sha256':COMP,'fixture_sha256':sha((F/'oracle.c').read_bytes()),'guard_fixture_sha256':sha((F/'guard.c').read_bytes()),'actual_C_profiles':['O0','O2','O2-UBSan-no-recover'],'initial_boolean_literal_compiler_refusal':{'source_sha256':'1bfc2f4d4ae38a86b317e530cf3c144233e048530b8fe4b2d3555d2e5f588fa9','exit':2,'object_bytes':0,'fix':'Use true/false JSON boolean literals; no compiler modification.'},'rows':len(rows),'native_calls':len(rows)+1,'actual_C_calls':3*(len(rows)+1),'classes_reject_accept':classes,'input_transcript_sha256':records.hexdigest(),'input_retained_all':True,'compiled_mutant_sha256':sha(wrong),'mutant_rejected_valid_and_accepted_bad_magic':True,'static_stack':stack,'actual_guard':guard,'whole_linux_acceptance':'HOLD'}
  a.report.write_text(json.dumps(rep,indent=2,sort_keys=True)+'\n');print(json.dumps(rep,sort_keys=True))
if __name__=='__main__':main()
