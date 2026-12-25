#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actually co-link the ordinary copied numeric CRC family with exact prior byte providers."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1];LOCK=R/'compatibility/native-linux-crc-ordinary-joint-v1-input-lock.json';LOCK_SHA='c90f1dce0e2787a59326d3623dee40c9e8688dd0a0170d86348f2933ea8fc6d3'
COMP='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07';P=ctypes.c_void_p;U=ctypes.c_uint64
def sha(b):return hashlib.sha256(b).hexdigest()
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
class V:
 def __init__(self,b):self.b=ctypes.create_string_buffer(b'\xa5'*16+b+b'\x73'*16,len(b)+32);self.n=len(b);self.p=ctypes.addressof(self.b)+16
 def bytes(self):
  assert self.b.raw[:16]==b'\xa5'*16 and self.b.raw[-16:]==b'\x73'*16;return self.b.raw[16:-16]
def crc(data,seed,width,poly,little):
 mask=(1<<width)-1;v=seed
 for x in data:
  if little:
   v^=x
   for _ in range(8):v=(v>>1)^(poly if v&1 else 0)
  else:
   v^=x<<(width-8)
   for _ in range(8):v=((v<<1)&mask)^(poly if v&(1<<(width-1)) else 0)
 return v
def crc4(seed,x,n):
 t=[0,7,14,9,11,12,5,2,1,6,15,8,10,13,4,3];x&=(1<<n)-1
 for i in range(((n+3)&~3)-4,-1,-4):seed=t[seed^((x>>i)&15)]
 return seed
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','provider16-root','provider32le-root','provider32extra-root','candidate-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 ap.add_argument('--candidate',required=True,choices=('nibble','block4'))
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 raw=LOCK.read_bytes();assert sha(raw)==LOCK_SHA;lock=json.loads(raw)
 source_pins={'nibble':('cdc1f7a93a8ae01c5af515a95628f53cf4487eb2f659babfffa1de9609c80242','0ace5b3496769ab00c646d3cdbff3fcffa9c0a2fe99db2aa6d7c86cc7c01dadf'),'block4':('9025fc5810503d8ee28f2430cca3f5e3bcd1753119714c1394289b8cfb41b50b','b3241faf183dd53d9bd2deafc236df8523bac09f580ad857566c666182e39f2d')}
 cs=a.candidate_source.read_bytes();ss,os=source_pins[a.candidate];assert sha(cs)==ss
 prior=R/'validation/native-linux-crc-ordinary-joint-v1-20261224/report.json';assert sha(prior.read_bytes())=='c475c80a25045dc2342325d574b8f9d39a5f02e9389c16cbe1575ceca9938070';prior_report=json.loads(prior.read_text())
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for r in lock['inputs']:
   p=(R/r['path']).resolve();assert p.is_relative_to(R);b=p.read_bytes();assert (len(b),sha(b))==(r['bytes'],r['sha256']);o=d/r['path'];o.parent.mkdir(parents=True,exist_ok=True);o.write_bytes(b)
  objs=[];fncount=0
  def obj(b,name,pin):
   nonlocal fncount;fncount+=len(re.findall(rb'^fn ',b,re.M));x=run(comp,input=b,env={'PATH':''});assert x==run(comp,input=b,env={'PATH':''}) and sha(x)==pin;p=d/(name+'.o');p.write_bytes(x);return p
  for p in lock['inputs'][:5]:
   original=(d/p['path']).read_bytes()
   if p['path']=='src/linux_crc47_supplied_values_v1.hepta':
    assert cs[:cs.index(b'fn native_linux_crc7')]==original[:original.index(b'fn native_linux_crc7')]
    objs.append(obj(cs,'crc47-'+a.candidate,os))
   else:objs.append(obj(original,Path(p['path']).stem,p['object_sha256']))
  for n,root in [('provider16',a.provider16_root),('provider32le',a.provider32le_root),('provider32extra',a.provider32extra_root)]:
   r=lock['external_provider_pins'][n];b=(root/r['file']).read_bytes();assert (blob(b),sha(b))==(r['blob'],r['source']);objs.append(obj(b,n,r['object']))
  dec=d/lock['inputs'][10]['path'];sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm)
  canonical=None;records=[]
  for order,inputs in [('forward',objs),('reverse',objs[::-1])]:
   so=d/(order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*inputs,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
   sm.NAMES={x.split()[2] for x in run('nm','-n',so).decode().splitlines() if len(x.split())==3 and x.split()[1]=='T'};assert len(sm.NAMES)==17
   stack=sm.analyze(so,fncount);assert stack['engineering_pass']==17
   guards=[]
   for idx,ncalls in zip(range(5,10),(8,8,12,12,5)):
    name=f'{order}-guard-{idx}';(d/(name+'.c')).write_bytes((d/lock['inputs'][idx]['path']).read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','-I.',name+'.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',name,cwd=d)
    g=json.loads(run(d/name));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':ncalls,'guard_faults':2};guards.append(g)
   l=ctypes.CDLL(str(so))
   def get(name,args):
    f=getattr(l,name);f.argtypes=args;f.restype=U;return f
   tablefs=[get('native_linux_crc8_populate_'+q+'_supplied_v1',[P,U,U]) for q in ('msb','lsb')];crc8=get('native_linux_crc8_supplied_values_v1',[P,U,P,U,U]);cf4=get('native_linux_crc4_supplied_values_v1',[U,U,U]);crc7=get('native_linux_crc7_be_supplied_values_v1',[P,U,U])
   cfg=[('crc16',16,0xa001,True),('crc_ccitt',16,0x8408,True),('crc_itu_t',16,0x1021,False),('crc32_le',32,0xedb88320,True),('crc32_be',32,0x04c11db7,False),('crc32c',32,0x82f63b78,True),('crc_t10dif',16,0x8bb7,False)]
   fs=[(get('native_linux_'+n+'_supplied_values_v1',[P,U,U]),w,p,little) for n,w,p,little in cfg]
   rng=random.Random(20261224);digest=hashlib.sha256();calls=0
   for k in range(128):
    n=[0,1,15,16,4095,4096][k] if k<6 else rng.randrange(1025);b=rng.randbytes(n);cut=rng.randrange(n+1)
    whole=V(b);left=V(b[:cut]);right=V(b[cut:]);poly=rng.randrange(256);tabs=[]
    for q,tf in enumerate(tablefs):
     expected=bytes(crc(bytes([i]),0,8,poly,bool(q)) for i in range(256));v=V(bytes(256));assert tf(v.p,256,poly)==0 and v.bytes()==expected;calls+=1;tabs.append(v)
    q=k%2;tv=tabs[q];seed8=rng.randrange(256);full=crc8(tv.p,256,whole.p,n,seed8);part=crc8(tv.p,256,left.p,cut,seed8);last=crc8(tv.p,256,right.p,n-cut,part);assert full==last==crc(b,seed8,8,poly,bool(q));calls+=3;digest.update(bytes([full]))
    seed7=rng.randrange(128)<<1;v=crc7(whole.p,n,seed7);part=crc7(left.p,cut,seed7);last=crc7(right.p,n-cut,part);assert v==last==crc(b,seed7,8,18,False);calls+=3;digest.update(bytes([v]))
    for f,w,p,little in fs:
     seed=rng.getrandbits(w);v=f(whole.p,n,seed);mid=f(left.p,cut,seed);last=f(right.p,n-cut,mid);assert v==last==crc(b,seed,w,p,little);calls+=3;digest.update(struct.pack('<Q',v))
    seed=rng.randrange(16);bits=rng.randrange(64);x=rng.getrandbits(64);v=cf4(seed,x,bits);assert v==crc4(seed,x,bits);calls+=1;digest.update(bytes([v]))
    assert whole.bytes()==b and left.bytes()==b[:cut] and right.bytes()==b[cut:] and all(len(t.bytes())==256 for t in tabs)
   smoke={'rows':128,'split_identity_algorithms':9,'actual_calls':calls,'transcript_sha256':digest.hexdigest()}
   assert smoke==prior_report['actual_profiles'][0]['ordinary_split_composition']
   if canonical is None:canonical=smoke
   else:assert smoke==canonical
   records.append({'order':order,'elf_sha256':sha(so.read_bytes()),'stack':stack,'actual_guard':guards,'ordinary_split_composition':smoke})
  out={'schema':'ordinary-CRC-copied-value-joint-crc47-candidate-v1','status':'PASS_EXACT_JOINT_LOCAL_VALUE_REPLACEMENT_ONLY','candidate':a.candidate,'candidate_source_sha256':ss,'candidate_object_sha256':os,'original_joint_receipt_sha256':sha(prior.read_bytes()),'input_lock_sha256':LOCK_SHA,'compiler_sha256':COMP,'object_count':8,'unique_exports':17,'actual_profiles':records,'actual_composed_calls':sum(r['ordinary_split_composition']['actual_calls'] for r in records),'actual_guard_calls':sum(sum(g['actual_calls'] for g in r['actual_guard']) for r in records),'scope':'Exactly one independent CRC47 ordinary numeric candidate replaces only the matching prior source/object, seven other ordinary copied-buffer providers and all old lock checks unchanged; actual double link no undefined or final relocation, all scoped stack gates. CRC4 is independent narrower supplied scalar candidate, prior broader original-domain scalar remains separate. Composition is numerical concatenation identity on synthetic data; no actual packet, device, storage, file, security/authentication, IRQ, kernel, or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','exports':17,'actual_composed_calls':out['actual_composed_calls'],'actual_guard_calls':out['actual_guard_calls']}))
if __name__=='__main__':main()
