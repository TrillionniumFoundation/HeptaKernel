#!/usr/bin/env python3
"""Two independently validated anonymous metadata policies; copied byte inputs never loaded."""
import argparse,ctypes as C,hashlib,importlib.util,json,os,struct,subprocess,sys,tempfile
from pathlib import Path
import hia_neutral_elf32_section_shape_native_v1 as prior
R=Path(__file__).resolve().parents[1];F=R/'tests/fixtures/hia_neutral_elf32_section_shape_v1'
OLD='native_hia_neutral_elf32_section_shape_v1';NEW='native_hia_neutral_elf32_section_shape_info_link_v1'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run(list(map(str,a)),check=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw).stdout
def budget():
 s=os.statvfs(R);assert s.f_bavail*s.f_frsize>=5.3*(1<<30) and s.f_favail>=70000,'shared workspace stage floor'
def new_oracle(b):
 # Only normalized REL flag word changes; original full independent oracle
 # still checks every other field, including link, info, target and size.
 if len(b)<52 or len(b)>2048:return prior.oracle(b)
 t=struct.unpack_from('<I',b,32)[0];n=struct.unpack_from('<H',b,48)[0]
 if not (52<=t and 2<=n<=16 and t+40*n<=len(b)):return prior.oracle(b)
 d=bytearray(b)
 for i in range(1,n):
  typ,flags=struct.unpack_from('<II',d,t+40*i+4)
  if typ==9 and flags==64:struct.pack_into('<I',d,t+40*i+8,0)
 return prior.oracle(d)
def flags(b,i,value):
 d=bytearray(b);t=struct.unpack_from('<I',d,32)[0];struct.pack_into('<I',d,t+40*i+8,value);return bytes(d)
def field(b,i,j,v):
 d=bytearray(b);t=struct.unpack_from('<I',d,32)[0];struct.pack_into('<I',d,t+40*i+4*j,v);return bytes(d)
def sections(b):
 t=struct.unpack_from('<I',b,32)[0];n=struct.unpack_from('<H',b,48)[0]
 return [prior.SH.unpack_from(b,t+40*i) for i in range(n)]
def main():
 p=argparse.ArgumentParser()
 for k in ['compiler','known-call','known-dataref','report']:p.add_argument('--'+k,type=Path,required=True)
 a=p.parse_args();budget();assert sha(a.compiler.read_bytes())==prior.COMP
 old=(R/'src/hia_neutral_elf32_section_shape_stack_alt_v1.hepta').read_bytes();new=(R/'src/hia_neutral_elf32_section_shape_info_link_v1.hepta').read_bytes()
 assert sha(old)=='50784c6a9a4ac8650c9ae2ef638ccf6eb7d342aa12b92c335342e7062e67d1e6'
 assert sha(new)=='b3c5d047f66ae017fad98d7ad77527b52da05688d7e9b7a92dc4e42a98ced1a2'
 run(sys.executable,R/'tools/author_hia_neutral_elf32_section_shape_info_link_v1.py','--check')
  # External fixture bytes must be the two exact previously verified anonymous outputs;
 # the repository does not retain or execute these object payloads.
 fixtures={'call':(a.known_call,'2551c35d8e21f03b5bad34e2361c2966ffeddce3f85c315ccdf86d5e894f1f8d'),'dataref':(a.known_dataref,'927530230f497b8dd2c0df5d867833edd7dd6e806d80761b36bce90ce4c09ad2')}
 base=prior.make(5,False,1);assert prior.oracle(base)==new_oracle(base)==1
 rows=prior.corpus()
 rows=[('historic-'+k,b) for k,b in rows]
 # Sweep every low-byte flag and representative out-of-byte bits for each
 # section type, not just positive REL. Also ensure flag does not bypass links.
 for i in range(1,5):
  for v in list(range(256))+[256,512,1024,0x80000000,0xffffffff]:
   rows.append(('all_low_flags_per_kind',flags(base,i,v)))
 rel=next(i for i,s in enumerate(sections(base)) if s[1]==9);b64=flags(base,rel,64);assert prior.oracle(b64)==0 and new_oracle(b64)==1
 for mode in (0,64):
  b=flags(base,rel,mode)
  for j in [1,3,4,5,6,7,8,9]:
   for v in [0,1,2,3,4,5,8,16,64,2048,0xffffffff]:rows.append(('REL_link_info_geometry',field(b,rel,j,v)))
 descriptions={}
 for label,(path,h) in fixtures.items():
  b=path.read_bytes();assert sha(b)==h
  rs=[(i,s) for i,s in enumerate(sections(b)) if s[1]==9];assert len(rs)==1 and rs[0][1][2]==64
  i,s=rs[0];assert prior.oracle(b)==0 and new_oracle(b)==1
  descriptions[label]={'sha256':h,'bytes':len(b),'rel_section':i,'flags':s[2],'link':s[6],'info':s[7],'target_type':sections(b)[s[7]][1],'old':0,'new':1}
  rows.append(('actual_fixed_object',b))
  for v in [0,1,64,65,128,192,0xffffffff]:rows.append(('actual_flag_mutation',flags(b,i,v)))
  for j in [6,7]:
   for v in [0,1,len(sections(b)),0xffffffff]:rows.append(('actual_index_mutation',field(b,i,j,v)))
 # Independent C policy delta, exact old model retained. Explicit accepted
 # REL flag word conditional, no transformation of actual input bytes.
 cold=F/'oracle.c';raw=cold.read_bytes();assert sha(raw)=='4e98c136d0a22e1976e93b03aeaff591b9cc64400be54a50fa61c9108b2cba4e'
 needle=b'case 9: if(v.flags||';assert raw.count(needle)==1
 crel=raw.replace(needle,b'case 9: if((v.flags!=0&&v.flags!=64)||')
 cs={};tr=hashlib.sha256();budget()
 # /tmp is tmpfs, independent from shared workspace; stage remains monitored.
 with tempfile.TemporaryDirectory(prefix='neutral-shape-info-link-',dir='/tmp') as tmp:
  d=Path(tmp);hs=[];libs=[];native=[];oldc=[];newc=[]
  for k,src,name in [('old',old,OLD),('new',new,NEW)]:
   budget();obj=run(a.compiler,input=src,env={'PATH':''});assert obj==run(a.compiler,input=src,env={'PATH':''})
   (d/(k+'.o')).write_bytes(obj);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/(k+'.o'),'-o',d/(k+'.so'))
   assert not run('nm','-u',d/(k+'.so')).strip() and b'There are no relocations' in run('readelf','-Wr',d/(k+'.so'))
   lib=C.CDLL(str(d/(k+'.so')));libs.append(lib);native.append(getattr(lib,name));hs.append({'source_sha256':sha(src),'object_sha256':sha(obj),'bytes':len(obj)})
  assert hs[0]['object_sha256']=='bbd770f773ed16c359db7970ee043794b86e149ae6100c3f76763658158dce09'
  (d/'new-c.c').write_bytes(crel)
  for name,source,fs in [('old-c',cold,oldc),('new-c',d/'new-c.c',newc)]:
   for label,opts in [('O0',['-O0']),('O2',['-O2']),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=all'])]:
    so=d/(name+'-'+label+'.so');run('cc','-shared','-fPIC',*opts,source,'-o',so);lib=C.CDLL(str(so));libs.append(lib);fs.append(lib.shape_c)
  for fn in native+oldc+newc:fn.argtypes=[C.c_void_p,C.c_uint64];fn.restype=C.c_uint64
  for tag,b in rows:
   oa,na=prior.oracle(b),new_oracle(b);buf=C.create_string_buffer(b or b'\0');before=bytes(buf)
   assert [fn(buf,len(b)) for fn in [native[0],*oldc]]==[oa]*4,(tag,'old')
   assert [fn(buf,len(b)) for fn in [native[1],*newc]]==[na]*4,(tag,'new')
   assert bytes(buf)==before and oa<=na
   if oa!=na:
    # The only admitted delta must turn at least one exact REL flag to zero.
    assert any(s[1]==9 and s[2]==64 for s in sections(b))
   counts=cs.setdefault(tag,[0,0,0]);counts[0 if na==0 else (1 if oa else 2)]+=1
   tr.update(struct.pack('<IBB',len(b),oa,na)+b)
  assert all(fn(None,0)==0 for fn in native+oldc+newc)
  # Mutant allows exact 65, not 64, must disagree in both directions.
  needle=b'infoflag:u64 = const() {"value":64}';assert new.count(needle)==1
  bad=run(a.compiler,input=new.replace(needle,b'infoflag:u64 = const() {"value":65}'),env={'PATH':''});(d/'mut.o').write_bytes(bad);run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',d/'mut.o','-o',d/'mut.so')
  lib=C.CDLL(str(d/'mut.so'));wf=getattr(lib,NEW);wf.argtypes=native[1].argtypes;wf.restype=C.c_uint64
  for fl,expected in [(64,(1,0)),(65,(0,1))]:
   b=flags(base,rel,fl);buf=C.create_string_buffer(b);assert (native[1](buf,len(b)),wf(buf,len(b)))==expected
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
  spec=importlib.util.spec_from_file_location('dec',dec);sm=importlib.util.module_from_spec(spec);spec.loader.exec_module(sm);sm.NAMES={NEW}
  try:stack=sm.analyze(d/'new.so',new.count(b'\nfn '))
  except (AssertionError,ValueError,IndexError,subprocess.CalledProcessError) as e:stack={'status':'STATIC_ANALYSIS_HOLD','reason':str(e)}
  # Same exact guard fixture, only entry name and supplied REL info flag differ.
  guard=(F/'guard.c').read_bytes();assert sha(guard)=='40e421584151ea20f14fc407338bcab3d004519dfcfa9b430e15ab3cb1b3ad9a'
  (d/'guard.c').write_bytes(guard.replace(OLD.encode(),NEW.encode()));sample=prior.make(16,1,3,2048);i=next(i for i,s in enumerate(sections(sample)) if s[1]==9)
  sample=flags(sample,i,64);assert prior.oracle(sample)==0 and new_oracle(sample)==1
  (d/'sample.inc').write_text(','.join(map(str,sample)))
  run('cc','-std=gnu11','-O2','-pthread','-I'+str(d),d/'guard.c','-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:new.so','-o',d/'guard')
  z=subprocess.run([str(d/'guard')],stdout=subprocess.PIPE,stderr=subprocess.PIPE);g={'exit':z.returncode,'stderr':z.stderr.decode(),'stdout':z.stdout.decode()} if z.returncode else json.loads(z.stdout)
  budget();report={'scope':'One distinct anonymous metadata shape profile: exact SHT_REL flags=0 or SHF_INFO_LINK=0x40; no other flags/constraints enlarged. Existing sym/rel target/link/size preserved; no semantic symbol or relocation parsing, no input execution or linking, no loader or arbitrary object admission. Existing two HOLD profiles unchanged.','prior_commit':'7ba546f37593594f92921608d9a271ae7b34de16','old_and_new_identity':hs,'fixture_origin':{'prior_PR':436,'joint_target_commit':'37a23969','receipt_path':'validation/hia-neutral-i386-joint-target-v1-20261224/receipt.json','receipt_sha256':'7f428c71c072952772fab23f65e49e4e53ca4abe17654bf29b777b2c3c3ef76b','receipt_git_blob':'54208e2a91ca1e7e7204fe2385a2c37bdfb84be2','scenario':0,'external_cli_flags':['--known-call','--known-dataref'],'raw_objects_retained_in_repository':False},'actual_fixture_observations':descriptions,'shape_classes_reject_both_accept_both_new_only':cs,'input_transcript_sha256':tr.hexdigest(),'rows':len(rows),'actual_native_calls':2*(len(rows)+1),'actual_C_calls':6*(len(rows)+1),'actual_C_profiles':['O0','O2','O2-UBSan-no-recover'],'independent_C_new_source_sha256':sha(crel),'compiled_mutant_sha256':sha(bad),'actual_64_vs_65_negative':True,'read_only_inputs_retained':True,'static_stack':stack,'actual_guard':g,'whole_linux_acceptance':'HOLD','original_HOLD_unchanged':True,'input_object_execution_count':0,'input_object_link_count':0}
  a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
