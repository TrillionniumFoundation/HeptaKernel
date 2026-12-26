#!/usr/bin/env python3
"""Ordinary internal packed inputs and two output values; not original external ABI compatibility."""
import argparse,hashlib,importlib.util,json,random,struct,subprocess,tempfile
from pathlib import Path
R=Path(__file__).resolve().parents[1]
import hia_disjoint_ordinary_abi_envelope_v1 as abi
COMP=abi.COMP;sha=abi.sha;run=abi.run
PINS={'provider':('81b9d3f642892141563134991db28cc8f18786bfd1ad0eb3d5156dcc53733cdc','264be821068c3a529beb91917f8295a05816b4d977b482f8659d72ca02cfef97'),'consumer':('531873bbe632d5270145a10d70137a6997e70cfd53ffce85870a7bac8de7709d','253c11fe6f91bc977eb1e6ddfe4fc0aaad4b7fbe190c3ae6274b5220562e271c')}
MASK=(1<<64)-1
def main():
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==COMP
 priorpath=R/'validation/hia-disjoint-ordinary-abi-envelope-v1-20261224/receipt.json';prior=json.loads(priorpath.read_bytes());assert sha(priorpath.read_bytes())=='6b7da735e87043de8c3138258a08511d58bc6b2cdfe87bb7fb52148fc9883805'
 assert prior['scalar_return_arity'][2]['exit']==2 and any(x['scalar']==8 and x['provider']['exit']==2 for x in prior['outcomes'])
 rng=random.Random(20261224);rows=[[0]*8,[MASK]*8,[1]*8,list(range(8)),[1<<i for i in range(8)],[1<<63]*8]+[[rng.getrandbits(64) for _ in range(8)] for _ in range(1018)]
 records=bytearray()
 for row in rows:
  mix=0
  for i,v in enumerate(row):mix^=(v*(i+1))&MASK
  records+=struct.pack('<10Q',*row,sum(row)&MASK,mix)
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);objs=[];roster=[]
  for name,(ss,oo) in PINS.items():
   src=(R/'src'/f'hia_ordinary_packed_pair_{name}_v1.hepta').read_bytes();assert sha(src)==ss
   obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==oo and obj==run(comp,input=src,env={'PATH':''})
   o=d/f'{name}.o';o.write_bytes(obj);objs.append(o);meta=abi.obj_meta(o)
   assert meta['typed_plt32']==(1 if name=='consumer' else 0)
   assert meta['undefined_symbols']==(['native_hia_ordinary_packed_pair_v1'] if name=='consumer' else [])
   roster.append({'name':name,'source_sha256':ss,'object_sha256':oo,'actual_meta':meta})
  miss=subprocess.run(['ld','-shared','--no-undefined',str(objs[1]),'-o',str(d/'missing.so')],capture_output=True);assert miss.returncode and b'native_hia_ordinary_packed_pair_v1' in miss.stderr
  dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'native_hia_ordinary_packed_pair_v1','native_hia_ordinary_packed_pair_consumer_v1'}
  fixture=R/'tests/fixtures/hia_disjoint_ordinary_packed_pair_v1/consumer.c';(d/'consumer.c').write_bytes(fixture.read_bytes());guard=R/'tests/fixtures/hia_disjoint_ordinary_packed_pair_v1/guard.c';profiles=[]
  for order,objects in [('forward',objs),('reverse',objs[::-1])]:
   so=d/f'{order}.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*objects,'-o',so)
   assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so) and b'NEEDED' not in run('readelf','-Wd',so)
   stack=sm.analyze(so,2);assert stack['engineering_pass']==2
   results=[]
   for name,opts,negative in [('O0',['-O0'],False),('O2',['-O2'],False),('UBSan',['-O2','-fsanitize=undefined','-fno-sanitize-recover=undefined'],False),('wrong_expected',['-O2'],True)]:
    b=bytearray(records)
    if negative:b[64]^=1
    (d/'rows.bin').write_bytes(b);co=d/f'{order}-{name}.o';exe=d/f'{order}-{name}'
    run('cc','-std=gnu11',*opts,'-ffile-prefix-map='+str(d)+'=.',f'-DROWS={len(rows)}','-c','consumer.c','-o',co,cwd=d)
    run('cc',*opts,co,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',exe,cwd=d)
    dis=run('objdump','-d',exe).decode();assert '<baseline8>:' in dis and 'call' in dis and any('call' in line and '<baseline8>' in line for line in dis.splitlines())
    child=subprocess.run([str(exe)],capture_output=True);assert child.returncode==(2 if negative else 0),(order,name,child.returncode,child.stderr)
    results.append({'profile':name,'consumer_object_sha256':sha(co.read_bytes()),'consumer_elf_sha256':sha(exe.read_bytes()),'input_sha256':sha(b),'exit':child.returncode,'actual_direct_eight_arg_call_present':True})
   gx=d/f'{order}-guard';run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',guard,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',gx)
   g=json.loads(run(gx));assert g=={'status':'PASS','stack_bytes':16384,'caller_reserve_bytes':4096,'actual_calls':12,'guard_faults':8}
   profiles.append({'order':order,'elf_sha256':sha(so.read_bytes()),'strict_static':stack,'actual_external_C_profiles':results,'actual_guard':g})
  report={'schema':'hia-ordinary-packed-pair-v1','status':'PASS_INTERNAL_PACKED_NUMERIC_CONTRACT_ONLY','compiler_sha256':COMP,'prior_abi_envelope_sha256':sha(priorpath.read_bytes()),'objects':roster,'profiles':profiles,'input_transcript_sha256':sha(records),'rows_per_positive_profile':len(rows),'actual_direct_C_eight_scalar_struct_pair_calls':len(rows)*6,'actual_HIA_packed_provider_consumer_calls':len(rows)*12,'actual_guard_calls':24,'actual_guard_fault_controls':16,'actual_missing_provider_exit':miss.returncode,'consumer_source_sha256':sha(fixture.read_bytes()),'guard_source_sha256':sha(guard.read_bytes()),'scope':'Synthetic neutral reference with eight x64 SysV external C scalar arguments and two-field struct result. HIA uses a distinct internal borrowed 64-byte input and 16-byte output protocol, four physical slots, one scalar status; no claiming original direct 8-arg or two-return external ABI compatibility (fixed compiler rejects those declarations). Actual independent C numeric oracle, typed ordinary provider/consumer, strict guard. Not an original Linux function, real ABI adapter, kernel or production.'}
  a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({k:report[k] for k in ('status','actual_direct_C_eight_scalar_struct_pair_calls','actual_HIA_packed_provider_consumer_calls','actual_guard_calls')}))
if __name__=='__main__':main()
