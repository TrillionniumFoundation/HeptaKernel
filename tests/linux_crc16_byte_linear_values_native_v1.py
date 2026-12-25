#!/usr/bin/env python3
"""Anonymous supplied CRC16 byte values only. Isolated existing ABI alternative."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,random,struct,subprocess,sys,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
NAMES=['native_linux_crc_ccitt_byte_value_v1','native_linux_crc_itu_t_byte_value_v1']
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
OLD_C='5f1f6405a41854008b0ec53fae9d1bd1b89da013';OLD_S='8283425ba06790c37bfb20f9758d8ea9219fbbb272922086674f8ca2a12df57c';OLD_O='7cfcfb84bb89c7b097bf7a6559d60705558c7b7fa4407a260088275716ba63ce'
NEW_S='267b0d80c7d70dbc7c69be50267d21bba2a4cac695d9f6e42bd1ff04c47db8cf';NEW_O='1a53276d20c21dfb9817a91f9d0f711ebd2089cfd6412a9db083691e57461468'
FIX='tests/fixtures/linux_crc16_byte_values_v1';LOCK='compatibility/native-linux-crc16-byte-values-v1-source-lock.json'
MASK=(1<<64)-1
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw).stdout
def budget():
 s=os.statvfs(R);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000
def load_provider(root):
 old=(root/'src/linux_crc16_byte_values_v1.hepta').read_bytes();assert sha(old)==OLD_S and blob(old)=='22f12536047d26305ea7fe13584d01827b393d59'
 rec=(root/'docs/evidence/native-linux-crc16-byte-values-v1.json').read_bytes();assert sha(rec)=='38c456f369205a49b185af60d8649a84b5e6fa2f98a3e703753884e0a60c6b02' and blob(rec)=='1f615984e4fa4373e041de81c82be0dc51f6e01b'
 lock=(root/LOCK).read_bytes();assert sha(lock)=='71f4e7c8aeaa10225dbf1f59eedc649aada62297b4ba1af161dc702935fae36f' and blob(lock)=='cb65db41df98df09f4f041a49ae8da023d6303a6'
 l=json.loads(lock);raw=[]
 for name,row in l['source_files'].items():
  b=(R/'tests/linux_reference/crc16_values_locked'/name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and blob(b)==row['git_blob'];raw.append(b)
 for name,row in l['exact_excerpts'].items():
  b=(root/FIX/name).read_bytes();assert len(b)==row['bytes'] and sha(b)==row['sha256'] and any(b in q for q in raw)
 c=root/FIX/'oracle.c';assert sha(c.read_bytes())=='762c66b2ca752cd3dc962a99f4aebd9521cb98aa51c57b35707ed2af976ab47d'
 guard=root/'tests/linux_crc16_byte_values_v1_stack.c';assert sha(guard.read_bytes())=='db4b79bf74b7445e28617bddd009559e626c0a2270ff135a65cef71c961b340a'
 compare=root/'tests/linux_crc16_byte_values_v1_compare.py';assert sha(compare.read_bytes())=='c58c41f65a4643d2cdb21e91ef6aac3876a222a0a21b522fe587e6784171dda7'
 sp=importlib.util.spec_from_file_location('prior_compare',compare);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m)
 return old,json.loads(rec),l,c,guard,m
def old_loop(mode,s,b):
 s&=65535;b&=255
 v=s^b if mode==0 else s^(b<<8)
 for _ in range(8):
  if mode==0:v=(v>>1)^(0x8408*(v&1))
  else:v=((v<<1)&65535)^(0x1021*((v>>15)&1))
 return v
def linear_table(mode,i):
 if mode==0:
  x=i^((i<<4)&255);return (x<<8)^(x<<3)^(x>>4)
 x=i^(i>>4);return ((x<<12)^(x<<5)^x)&65535
def linear(mode,s,b):
 s&=65535;b&=255
 return linear_table(mode,(s^b)&255)^(s>>8) if mode==0 else linear_table(mode,((s>>8)^b)&255)^((s<<8)&65535)
def cases(m):
 for mode,s,b in m.cases():yield 'prior',mode,s,b
 # Independent exhaustive index × preserved rest byte, mixed high bits.
 for mode in (0,1):
  for i in range(256):
   for rest in range(256):
    b=(i*17+rest*29+13)&255
    s=(rest<<8)|(i^b) if mode==0 else ((i^b)<<8)|rest
    high_s=((i*0x9e3779b9+rest*0x7f4a7c15)<<16)&MASK
    high_b=((i*0x85ebca6b+rest*0xc2b2ae35)<<8)&MASK
    yield 'index_rest',mode,s|high_s,b|high_b
 for mode in (0,1):
  for s in (0,1,0x80,0x8000,0xffff,0xaaaa,0x5555,0xff00,0xff):
   for b in (0,1,0x80,0xff):
    for bit in range(16,64):yield 'seed_high_each_bit',mode,s|(1<<bit),b
    for bit in range(8,64):yield 'byte_high_each_bit',mode,s,b|(1<<bit)
    yield 'high_all',mode,s|0xffffffffffff0000,b|0xffffffffffffff00
def bind(p,names):
 h=C.CDLL(str(p));fs=[getattr(h,n) for n in names]
 for f in fs:f.argtypes=[C.c_uint64,C.c_uint64];f.restype=C.c_uint64
 return h,fs
def compile_graph(comp,d,old,new):
 builds={}
 for k,s,expected in [('old',old,OLD_O),('new',new,NEW_O)]:
  budget();o=run(comp,input=s,env={'PATH':''});assert sha(o)==expected and o==run(comp,input=s,env={'PATH':''});p=d/(k+'.o');p.write_bytes(o)
  assert not run('nm','-u',p).strip() and b'There are no relocations' in run('readelf','-Wr',p)
  so=d/(k+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so)
  assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
  abi=d/(k+'.abi');run('objcopy','--dump-section','.hia.abi='+str(abi),p,d/(k+'-copy.o'))
  builds[k]={'source_sha256':sha(s),'object_sha256':sha(o),'object_bytes':len(o),'abi_sha256':sha(abi.read_bytes()),'linked_sha256':sha(so.read_bytes())}
 assert (d/'old.abi').read_bytes()==(d/'new.abi').read_bytes()
 return builds
def compile_reference(d,c):
 files=[];profiles=[]
 for label,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'])]:
  so=d/(label+'.so');run('cc','-shared','-fPIC','-Wall','-Wextra','-Werror',*opts,'oracle.c','-o',so,cwd=c.parent)
  files.append(so);profiles.append({'name':label,'sha256':sha(so.read_bytes()),'flags':opts})
 return files,profiles
def generate_corpus(path,m):
 stream=hashlib.sha256();hist=hashlib.sha256();counts={}
 with path.open('wb') as out:
  for tag,mode,s,b in cases(m):
   want=old_loop(mode,s,b);assert want==m.model(mode,s,b)==linear(mode,s,b);raw=struct.pack('<4Q',mode,s,b,want);out.write(raw);stream.update(raw)
   if tag=='prior':hist.update(raw)
   counts[tag]=counts.get(tag,0)+1
 assert hist.hexdigest()=='42d170f3957d1df68e669d136e06583017cd83b2acc50c31d474db6359028aed' and counts['prior']==159680
 return counts,hist.hexdigest(),stream.hexdigest()
def main():
 p=argparse.ArgumentParser()
 for k in ('compiler','provider-root','report'):p.add_argument('--'+k,required=True,type=Path)
 a=p.parse_args();budget();assert sha(a.compiler.read_bytes())==COMP
 old,prev,lock,c,guard,m=load_provider(a.provider_root);new=(R/'src/linux_crc16_byte_linear_values_v1.hepta').read_bytes();assert sha(new)==NEW_S
 with tempfile.TemporaryDirectory(prefix='crc16-byte-linear-',dir='/tmp') as tmp:
  d=Path(tmp);builds=compile_graph(a.compiler,d,old,new);refs,profiles=compile_reference(d,c);hl=[];fn=[]
  for path,names in [(d/'old.so',NAMES),(d/'new.so',NAMES),*[(x,['original_ccitt','original_itu']) for x in refs]]:
   h,f=bind(path,names);hl.append(h);fn.append(f)
  basis={};tables={}
  for mode in (0,1):
   b=[old_loop(mode,0,1<<i) for i in range(8)];basis[str(mode)]=b;table=[]
   for i in range(256):
    x=0
    for k in range(8):
     if i&(1<<k):x^=b[k]
    want=linear_table(mode,i);assert x==want==old_loop(mode,0,i) and all(f[mode](0,i)==want for f in fn);table.append(want)
   tables[str(mode)]=sha(struct.pack('<256H',*table))
  counts,hist,stream=generate_corpus(d/'corpus.bin',m);total=0
  with (d/'corpus.bin').open('rb') as f:
   for raw in iter(lambda:f.read(32),b''):
    mode,s,b,w=struct.unpack('<4Q',raw);assert all(fs[mode](s,b)==w for fs in fn),(mode,s,b,w);total+=1
  assert total==sum(counts.values())
  guard_exe=d/'guard';run('cc','-O2','-std=gnu11','-Wall','-Wextra','-Werror','-pthread',guard,'-o',guard_exe,'-ldl')
  guarded={}
  for k in ('old','new'):
   z=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(guard_exe),str(d/(k+'.so')),str(d/'corpus.bin')],capture_output=True,timeout=30);assert z.returncode==0,(z.returncode,z.stderr)
   q=json.loads(z.stdout);assert q==dict(status='PASS',actual_native_calls=total,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True);guarded[k]=q
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
  sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=set(NAMES)
  try:static=sm.analyze(d/'new.so',new.count(b'\nfn '))
  except (AssertionError,ValueError,IndexError,subprocess.CalledProcessError) as e:static={'status':'STATIC_HOLD','reason':str(e)}
  mutants={}
  for mode,needle,replacement in [(0,b'three:u64 = const() {"value":3}',b'three:u64 = const() {"value":2}'),(1,b'five:u64 = const() {"value":5}',b'five:u64 = const() {"value":4}')]:
   assert new.count(needle)==1;o=run(a.compiler,input=new.replace(needle,replacement),env={'PATH':''});p=d/f'wrong{mode}.o';p.write_bytes(o);so=d/f'wrong{mode}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);h,f=bind(so,NAMES)
   for i in range(256):
    w=linear(mode,0,i);bad=f[mode](0,i)
    if bad!=w:assert all(fs[mode](0,i)==w for fs in fn);mutants[str(mode)]={'object_sha256':sha(o),'index':i,'want':w,'observed':bad};break
   else:raise AssertionError('undetected')
  budget();report={'scope':'Independent scalar supplied u64 seed/byte CRC16 CCITT and ITU-T table math only; seed low16 and byte low8 exactly as old. Same ABI mutually exclusive; no actual package, file processing, device, security, network or kernel use.','prior_commit':OLD_C,'prior_source_lock':lock,'prior_corpus_sha256':hist,'prior_original_159680_replayed':True,'basis_proof':'Each recurrence and direct shift/mask/XOR expression is GF(2)-linear on 8 input bits. Checked equality of all eight basis vectors, all 256 reconstructed linear sums and exact original C table outputs independently for each mode. Remaining seed byte XOR is unchanged, index×rest exhaustive with high-bit masks.','basis_vectors':basis,'table_sha256':tables,'actual_table_calls_each_profile':512,'corpus_counts':counts,'full_corpus_sha256':stream,'rows':total,'actual_C_calls':3*(total+512),'actual_HIA_calls':2*(total+512),'original_C_profiles':profiles,'same_ABI_separate_objects':builds,'old_prior_static':prev['stack'],'new_strict_static':static,'actual_16KiB_4KiB_guard':guarded,'compiled_wrong_controls':mutants,'original_provider_unchanged':True,'whole_linux_acceptance':'HOLD'}
  a.report.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n');print(json.dumps({'rows':total,'counts':counts,'static':static,'guard':guarded},sort_keys=True))
if __name__=='__main__':main()
