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
 for n in ('compiler','provider16-root','provider32le-root','provider32extra-root','crc47-source','crc16-source','provider16-candidate','provider32le-candidate','provider32extra-candidate','t10-source','crc8-source','crc8-unroll-source','crc32-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 raw=LOCK.read_bytes();assert sha(raw)==LOCK_SHA;lock=json.loads(raw)
 replacements={'src/linux_crc47_supplied_values_v1.hepta':(a.crc47_source,'b6ee22ab8e47b13e79c9dcec6e4468b7d10c2af0316413ecf53166470f179f7d','d05db8f5a8be38b14c348fd13ef189f946fac0ebe3f2fbd230f1d844bb0d73ea'),'src/linux_crc16_supplied_values_v1.hepta':(a.crc16_source,'c93da84491fd3fe47ac3da5200e59991be98471522312ee8be4257688aac6beb','b5881f1991053b8210ee7b8947c842347c0ce0488d50884cb17989309a7ad9f0')}
 replacements['src/linux_crc_t10dif_supplied_values_v1.hepta']=(a.t10_source,'6c87349bb0b2563c53623584b9bbef580fbce9418e05f6dcb43f6acdd5b94de2','fd576333e211052556e60a8a19e213b1b0ace48cc7e5d252ecb157537a9aabcd')
 replacements['src/linux_crc8_supplied_values_v1.hepta']=(a.crc8_source,'802819d0725a691d098a1a7b9ac853d84c07b40b802e4b05be7ce294f96c0230','2ea721ad58868f31096ce340d1adb04038c02313bf3a5d5c1e306bc5ea374251')
 replacements['src/linux_crc32_supplied_values_v1.hepta']=(a.crc32_source,'78e734c1956f3994f90bfbf433902e80add5fa0bd72a869f71892f54435a9b34','887686de21ff3099eddbd98f28dea170807e899d86e34c25cc2fb4e706b158c3')
 provider_replacements={'provider16':(a.provider16_candidate,'267b0d80c7d70dbc7c69be50267d21bba2a4cac695d9f6e42bd1ff04c47db8cf','1a53276d20c21dfb9817a91f9d0f711ebd2089cfd6412a9db083691e57461468'),'provider32le':(a.provider32le_candidate,'1a3d1f607a510ce3696e9ed0888e2797868b8cff084a2879a6c4d171d61158a8','65552f5b112d00d92aea052159b9bc88b807ebabddb25c57548ca1851cce17f8')}
 provider_replacements['provider32extra']=(a.provider32extra_candidate,'bf9f5bc76c3392ed79ed2a70a5e06527bd27fcec093b7a30f0753325846c2a5f','64a455a9d59a0f919bf1067a34c5fadbd37536b670132146958bba79a0aa0d46')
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
   if p['path'] in replacements:
    path,ss,os=replacements[p['path']];cs=path.read_bytes();assert sha(cs)==ss
    if p['path']=='src/linux_crc47_supplied_values_v1.hepta':
     f4=cs[cs.index(b'fn native_linux_crc4'):cs.index(b'fn native_linux_crc7')];f7=cs[cs.index(b'fn native_linux_crc7'):]
     assert sha(f4)=='a031d92db758f68a00d51bddb0a94abaf8d61526bc7b429aa69572cc5a31b838' and sha(f7)=='1053b0b87753103eb5ed18f3e6f385fe21129275ba78ce946ae057c940d5ba1b'
    elif p['path']=='src/linux_crc16_supplied_values_v1.hepta':assert cs[:cs.index(b'fn modbus_step(')]==original[:original.index(b'fn modbus_step(')]
    elif p['path']=='src/linux_crc_t10dif_supplied_values_v1.hepta':assert cs[:cs.index(b'fn round_byte(')]==original[:original.index(b'fn round_byte(')]
    elif p['path']=='src/linux_crc32_supplied_values_v1.hepta':
     assert cs.splitlines()[1]==original.splitlines()[1] and b'\nimport ' not in cs
    else:
     unroll=a.crc8_unroll_source.read_bytes();assert sha(unroll)=='cc202fb6ae50b5dbb13442b4fc266316a8f066b974822c29d54914aa635f1913'
     assert cs[:cs.index(b'fn populate(')]==original[:original.index(b'fn populate(')] and cs[cs.index(b'fn native_linux_crc8_supplied_values_v1('):]==unroll[unroll.index(b'fn native_linux_crc8_supplied_values_v1('):]
    objs.append(obj(cs,Path(p['path']).stem+'-candidate',os))
   else:objs.append(obj(original,Path(p['path']).stem,p['object_sha256']))
  for n,root in [('provider16',a.provider16_root),('provider32le',a.provider32le_root),('provider32extra',a.provider32extra_root)]:
   r=lock['external_provider_pins'][n];b=(root/r['file']).read_bytes();assert (blob(b),sha(b))==(r['blob'],r['source'])
   if n in provider_replacements:
    path,ss,os=provider_replacements[n];candidate=path.read_bytes();assert sha(candidate)==ss
    assert candidate.splitlines()[1]==b.splitlines()[1]
    objs.append(obj(candidate,n+'-candidate',os))
   else:objs.append(obj(b,n,r['object']))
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
  out={'schema':'ordinary-CRC-copied-value-joint-eight-candidates-v1','status':'PASS_EIGHT_EXACT_LOCAL_VALUE_REPLACEMENTS_ONLY','replacements':{k:{'candidate_source_sha256':v[1],'candidate_object_sha256':v[2]} for k,v in replacements.items()},'provider_replacements':{k:{'candidate_source_sha256':v[1],'candidate_object_sha256':v[2]} for k,v in provider_replacements.items()},'original_joint_receipt_sha256':sha(prior.read_bytes()),'input_lock_sha256':LOCK_SHA,'compiler_sha256':COMP,'object_count':8,'unique_exports':17,'actual_profiles':records,'actual_composed_calls':sum(r['ordinary_split_composition']['actual_calls'] for r in records),'actual_guard_calls':sum(sum(g['actual_calls'] for g in r['actual_guard']) for r in records),'scope':'Exactly eight independent ordinary numeric candidate objects replace only matching prior source/objects, all original lock checks unchanged; actual double link no undefined or final relocation, all scoped stack gates. CRC4 is independent narrower supplied scalar candidate, prior broader original-domain scalar remains separate. Composition is numerical concatenation identity on synthetic data; no actual packet, device, storage, file, security/authentication, IRQ, kernel, or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(out,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':'PASS','exports':17,'actual_composed_calls':out['actual_composed_calls'],'actual_guard_calls':out['actual_guard_calls']}))
if __name__=='__main__':main()
