#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent joint ELF/stack/guard validation of eight anonymous LZ4/LZ4HC helper exports."""
import argparse,ctypes,hashlib,importlib.util,json,random,re,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import linux_lz4_supplied_scalar_native_v1 as scalar
import linux_lz4_bound_supplied_native_v1 as bound
import linux_lz4hc_sequence_supplied_native_v1 as seq
PINS={
'linux_lz4_supplied_scalar_v1':(scalar.SOURCE,scalar.OBJ,'native-linux-lz4-supplied-scalar-v1-20261224/report.json','linux_lz4_scalar_v1/guard.c'),
'linux_lz4_count_supplied_values_v1':('71009dbed8841d028ff6f1b877e541e29655a8c982666e26a0d1569bcb7d3df5','dacf0803f0453e99f1e88c3a1859e1ab2be3a9c8e69dfd368d9433df40baacc7','native-linux-lz4-count-supplied-values-v1-20261224/report.json','linux_lz4_scalar_v1/count_guard.c'),
'linux_lz4_bound_supplied_v1':(bound.SOURCE,bound.OBJ,'native-linux-lz4-bound-supplied-v1-20261224/report.json','linux_lz4_scalar_v1/bound_guard.c'),
'linux_lz4hc_hash_supplied_v1':('ceace753ee484fa7151bfc993f6b7ffa23037a2693f41e2c4c2c942704a1ce51','17ef71469e8b04ecdc0228a0b6d70bf18b89a6c19e1c1fd064d669c1d466cd05','native-linux-lz4hc-hash-v1-20261224/receipt.json','linux_lz4hc_hash_v1/guard.c'),
'linux_lz4hc_sequence_supplied_v1':(seq.SOURCE,seq.OBJ,'native-linux-lz4hc-sequence-v1-20261224/receipt.json','linux_lz4hc_sequence_v1/guard.c')}
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*args,**kw):
 p=subprocess.run([str(a) for a in args],capture_output=True,**kw)
 if p.returncode:raise RuntimeError((p.returncode,p.stdout[-1000:],p.stderr[-3500:]))
 return p.stdout
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args()
 comp=a.compiler.resolve();assert sha(comp.read_bytes())==scalar.COMP
 source_roster=[];symbols=set();prior_frames={};u=ctypes.c_uint64;p=ctypes.c_void_p
 q=random.Random(20261224);rows=[]
 for i in range(256):
  b=q.randbytes(1032);peer=bytearray(b);k=[0,1,7,8,9,31,32,63,64,255,256,1023,1032][i%13]
  if k<1032:peer[k]^=1
  lit=[0,1,7,8,15,16,270,271,1024][i%9];ml=[4,18,19,20,275,530,4096][i%7];d=q.randrange(1,65536);lim=[0,8,9,2048][i%4];flag=i%2
  rows.append((b,bytes(peer),k,lit,ml,d,lim,flag))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths=[];imports=[]
  for name,(ss,os_,receipt,guard) in PINS.items():
   src=(R/'src'/f'{name}.hepta').read_bytes();assert sha(src)==ss
   raw=run(comp,input=src,env={'PATH':''});assert sha(raw)==os_ and raw==run(comp,input=src,env={'PATH':''})
   o=d/f'{name}.o';o.write_bytes(raw);paths.append(o);names=re.search(rb'exports\(([^)]*)\)',src).group(1).decode().split(',');assert not symbols.intersection(names);symbols.update(names)
   rr=run('readelf','-Wr',o).decode();imports.extend((name,line.split()[-3:]) for line in rr.splitlines() if 'R_X86_64_PLT32' in line)
   r=(R/'validation'/receipt).read_bytes();j=json.loads(r);assert j['source_sha256']==ss and j['object_sha256']==os_
   prior_frames[name]=j.get('static_stack',j.get('static_stack_profiles',[{}])[0])['frames']
   source_roster.append({'name':name,'source_sha256':ss,'object_sha256':os_,'prior_receipt_sha256':sha(r),'guard_source_sha256':sha((R/'tests/fixtures'/guard).read_bytes()),'exports':names})
  assert len(symbols)==8 and len(imports)==1 and 'native_linux_lz4_common_bytes_supplied_v1' in ' '.join(imports[0][1])
  miss=subprocess.run(['ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*map(str,paths[1:]),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode and b'native_linux_lz4_common_bytes_supplied_v1' in miss.stderr
  # Count receipt already includes the exact scalar provider: subtract that duplicate.
  expected_frames=sum(prior_frames.values())-prior_frames['linux_lz4_supplied_scalar_v1'];assert expected_frames==17
  profiles=[];transcripts=[]
  dec=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES=symbols
  for direction,objects in [('forward',paths),('reverse',paths[::-1])]:
   so=d/f'{direction}.so'
   run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
   actual={line.split()[-1] for line in run('nm','-D','--defined-only',so).decode().splitlines() if ' T ' in line};assert actual==symbols
   lib=ctypes.CDLL(str(so))
   def f(name,args):
    v=getattr(lib,name);v.argtypes=args;v.restype=u;return v
   h4=f('native_linux_lz4_hash4_supplied_v1',[u,u]);h5=f('native_linux_lz4_hash5_supplied_v1',[u,u,u])
   common=f('native_linux_lz4_common_bytes_supplied_v1',[u,u,u]);pos=f('native_linux_lz4_hash_position_supplied_v1',[p,u,u,u]);count=f('native_linux_lz4_count_supplied_values_v1',[p,u,p,u,u,u]);bnd=f('native_linux_lz4_compress_bound_supplied_v1',[u,u]);hc=f('native_linux_lz4hc_hash_supplied_v1',[p,u,u]);sequence=f('native_linux_lz4hc_sequence_supplied_v1',[p,u,p,u,u,u])
   record=bytearray();native=0
   for data,peer,k,lit,ml,dist,lim,flag in rows:
    x=ctypes.create_string_buffer(data,1032);y=ctypes.create_string_buffer(peer,1032)
    for profile,width,be in [(0,64,0),(1,64,1),(2,32,0),(3,32,1)]:
     order='big' if be else 'little';word=int.from_bytes(data[:4],order);word8=int.from_bytes(data[:8],order)
     if word8==0:raise AssertionError('nonzero deterministic corpus')
     ch=hc(x,1032,be);h_a=h4(word,0);h_b=h4(word,2);pv=pos(x,1032,2,profile);five=h5(word8,1,be)
     assert ch==((word*2654435761)&0xffffffff)>>17 and (ch>>3)==h_a and (ch>>2)==h_b==pv and five==scalar.h5(word8,1,be)
     nonzero=word8 if width==64 else word;assert nonzero!=0
     cb=common(nonzero,width,be);pc=count(x,1032,y,1032,1032,profile);bv=bnd(lit,width)
     assert cb==scalar.common(nonzero,width,be) and pc==k and bv==bound.value(lit,width)
     record+=struct.pack('<8Q',ch,h_a,h_b,pv,five,cb,pc,bv);native+=8
    out=ctypes.create_string_buffer(b'\xa5'*2048,2048);want,wb,status=seq.expected(lit,ml,dist,lim,flag,data)
    result=sequence(x,1032,out,2048,lit|(ml<<32),dist|(lim<<16)|(flag<<32));assert (result,out.raw)==(want,wb) and x.raw==data and y.raw==peer
    record+=struct.pack('<Q',result)+out.raw;native+=1
   digest=sha(record);transcripts.append(digest);guards=[]
   for name,(_,_,receipt,guard) in PINS.items():
    gs=R/'tests/fixtures'/guard;exe=d/f'{direction}-{name}-guard'
    run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','-I',gs.parent,gs,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe)
    observed=json.loads(run(exe));original=json.loads((R/'validation'/receipt).read_bytes());expected=original.get('actual_guard',original.get('actual_guard_profiles',[None])[0]);assert observed==expected,(name,observed,expected)
    guards.append({'name':name,'actual':observed})
   stack=sm.analyze(so,expected_frames-len(symbols));assert stack['engineering_pass']==8
   profiles.append({'direction':direction,'elf_sha256':sha(so.read_bytes()),'transcript_sha256':digest,'actual_native_entry_calls':native,'actual_guard_profiles':guards,'static_stack':stack})
  assert len(set(transcripts))==1
  report={'schema':'ordinary-lz4-joint-values-v1','status':'PASS_ORDINARY_JOINT_ONLY','compiler_sha256':scalar.COMP,'source_roster':source_roster,'unique_objects':5,'unique_exports':8,'expected_frames_from_prior_exact_receipts':expected_frames,'initial_frame_argument_history':'First joint run correctly refused 8+8 vs 17 frame shape; count receipt includes scalar provider. Expected 17 independently derived as sum prior exact frame rosters less one scalar duplicate, decoder unchanged; a second run finished both link orders but outer serialization shadowed argparse variable a, renamed hash outputs and reran.','typed_import_count':1,'typed_imports':imports,'missing_provider_exit':miss.returncode,'actual_joint_profiles':profiles,'rows_per_order':len(rows),'actual_entry_calls_total':sum(x['actual_native_entry_calls'] for x in profiles),'actual_guard_calls_total':sum(g['actual']['actual_calls'] for x in profiles for g in x['actual_guard_profiles']),'actual_guard_fault_controls':sum(g['actual']['guard_faults'] for x in profiles for g in x['actual_guard_profiles']),'scope':'Same independent supplied values and scratch only. Five real objects, distinct link orders, exact previously qualified isolated bodies and original C receipts; no new original C qualification or new exports. Hash relation and copied independent prefix count, raw scalar bound independent of allocation, separately supplied sequence format. No actual compressor, dictionary, match state, live kernel, network or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','unique_objects','unique_exports','actual_entry_calls_total','actual_guard_calls_total','actual_guard_fault_controls')}))
if __name__=='__main__':main()
