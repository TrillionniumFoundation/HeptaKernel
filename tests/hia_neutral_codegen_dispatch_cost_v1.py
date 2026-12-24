#!/usr/bin/env python3
"""Actual counterbalanced ordinary host codegen dispatch cost, typed original vs fixed typed tail transform."""
import argparse,ctypes,json,statistics,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_abi_envelope_v1 as abi
import hia_neutral_i386_joint_target_v1 as joint
import hia_neutral_i386_codegen_dispatch_v1 as dispatch
import hia_neutral_typed_dispatch_tail_transform_v1 as trans
import hia_neutral_i386_tail_dispatch_v1 as tail
import hia_neutral_i386_dataref_object_v1 as dataref
R=Path(__file__).resolve().parents[1];run=abi.run;sha=abi.sha
def main():
 ap=argparse.ArgumentParser()
 for n in ('compiler','data-provider-source','report'):ap.add_argument('--'+n,required=True,type=Path)
 a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==abi.COMP
 fix=R/'tests/fixtures/hia_neutral_codegen_dispatch_cost_v1'
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp);paths=[];libs=[]
  for key,(name,sp,op) in joint.PINS.items():
   src=a.data_provider_source if key=='data' else R/'src'/(name+'.hepta');raw=src.read_bytes();assert sha(raw)==sp
   if key=='data':assert run('git','hash-object',src).decode().strip()==dataref.PBLOB
   obj=run(comp,input=raw,env={'PATH':''});assert sha(obj)==op;o=d/(key+'.o');o.write_bytes(obj);paths.append(o)
  src=(R/'src/hia_neutral_i386_codegen_dispatch_v1.hepta').read_bytes();assert sha(src)==dispatch.SRC;orig=run(comp,input=src,env={'PATH':''});assert sha(orig)==dispatch.OBJ;o=d/'orig.o';o.write_bytes(orig)
  src=(R/'src/hia_neutral_i386_tail_dispatch_v1.hepta').read_bytes();assert sha(src)==tail.SRC;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==tail.OBJ;p=d/'tail-emitter.o';p.write_bytes(obj);so=d/'tail-emitter.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);l=ctypes.CDLL(str(so));libs.append(l);f=l.native_hia_neutral_i386_tail_dispatch_object_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64];f.restype=ctypes.c_uint64;b=ctypes.create_string_buffer(1648);assert f(b,1648)==1648;code=b.raw[64:315]
  src=(R/'src/hia_neutral_typed_dispatch_tail_transform_v1.hepta').read_bytes();assert sha(src)==trans.SRC;obj=run(comp,input=src,env={'PATH':''});assert sha(obj)==trans.OBJ;p=d/'transform.o';p.write_bytes(obj);so=d/'transform.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',p,'-o',so);l=ctypes.CDLL(str(so));libs.append(l);f=l.native_hia_neutral_typed_dispatch_tail_transform_v1;f.argtypes=[ctypes.c_void_p,ctypes.c_uint64]*3;f.restype=ctypes.c_uint64
  data=orig+code;inp=ctypes.create_string_buffer(data,len(data));ref=ctypes.create_string_buffer(data,len(data));dst=ctypes.create_string_buffer(9608);assert f(inp,9859,ref,9859,dst,9608)==9608;patched=d/'patched.o';patched.write_bytes(dst.raw);assert orig[6184:9096]==dst.raw[6184:9096]
  dsos=[]
  for label,adapter in [('orig',o),('tail',patched)]:
   so=d/(label+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',adapter,*paths,'-o',so);assert not run('nm','-u',so).strip();dsos.append(so)
  spec={'chain':[(i%5,(0x01020304*(i+1))&0xffffffff) for i in range(16)],'branch':(0x12345678,[(0,17)]*8,[(1,31)]*8),'loop':[(i%5,0x100+i) for i in range(8)],'scalar':(0,17),'binary':5,'call':0x12345678,'data':bytes(range(256))}
  text='struct test_case {unsigned long len,size;const unsigned char *input;};\n';decl=[]
  for i,key in enumerate(dispatch.KEYS):
   payload=dispatch.wire(key,spec);text+=f'static const unsigned char c{i}[]={{'+(','.join(map(str,payload)) or '0')+'};\n';decl.append('{'+f'{len(payload)},{dispatch.SIZES[i]},c{i}'+'}')
  text+='static const struct test_case cases[]={'+','.join(decl)+'};\n';(d/'cases.h').write_text(text)
  exe=d/'bench';run('cc','-std=gnu11','-O2','-I'+str(d),fix/'bench.c','-ldl','-o',exe)
  runs=[json.loads(run(exe,*dsos,str(i%2))) for i in range(4)]
  totals={};pairs={}
  for k,key in enumerate(dispatch.KEYS):
   ratios=[];orig_times=[];tail_times=[];expected=None
   for r in runs:
    obs=[o for o in r['observations'] if o['kind']==k];assert len(obs)==4
    checks={o['checksum'] for o in obs};assert len(checks)==1
    if expected is None:expected=next(iter(checks))
    assert checks=={expected}
    aa=[o['elapsed_ns']/r['loops'] for o in obs if o['implementation']==0];bb=[o['elapsed_ns']/r['loops'] for o in obs if o['implementation']==1]
    assert len(aa)==len(bb)==2;orig_times+=aa;tail_times+=bb;ratios.append(statistics.mean(bb)/statistics.mean(aa))
   totals[key]={'paired_tail_over_original_median':statistics.median(ratios),'paired_min':min(ratios),'paired_max':max(ratios),'original_median_ns':statistics.median(orig_times),'tail_median_ns':statistics.median(tail_times),'checksum':expected}
  report={'schema':'hia-neutral-codegen-dispatch-cost-v1','status':'ACTUAL_COUNTERBALANCED_HOST_COST_ONLY','compiler_sha256':abi.COMP,'source_pins':{'original':dispatch.SRC,'tail_transform':trans.SRC,'tail_emitter':tail.SRC},'original_object_sha256':sha(orig),'transformed_object_sha256':sha(dst.raw),'linked_dso_sha256':[sha(x.read_bytes()) for x in dsos],'actual_process_runs':runs,'metrics':totals,'actual_timed_calls':sum(r['loops']*len(r['observations']) for r in runs),'scope':'Fixed ordinary neutral host code generation dispatcher, actual C caller, same 8 supplied buffers, exact pre/post output equality plus per-call digest, four independent processes counterbalanced order on own CPU affinity. Includes all host emitter work, not isolated call instruction or actual kernel/production performance; no generic compiler tailcall claim.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_timed_calls':report['actual_timed_calls'],'metrics':totals}))
if __name__=='__main__':main()
