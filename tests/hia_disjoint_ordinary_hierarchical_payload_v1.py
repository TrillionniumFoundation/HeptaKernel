#!/usr/bin/env python3
"""Actual hierarchical pure scalar designs near joint compiler payload/strict-stack ceilings."""
import argparse,importlib.util,json,resource,subprocess,tempfile
from pathlib import Path
import hia_disjoint_ordinary_payload_limits_v1 as base
import hia_disjoint_ordinary_payload_refinement_v1 as refine
R=Path(__file__).resolve().parents[1];sha=base.sha;run=base.run;PROFILE=base.PROFILE
def partition(n,k):
 q,r=divmod(n,k);return [q+(i<r) for i in range(k)]
def dispatcher(name,children,compact=False):
 lines=[f'fn {name}() -> (u64) effects(trap) entry(start)','block start()']
 if compact:
  lines.append(f'  first:u64 = call() {{"function":"{children[0]}"}}')
  last='first';begin=1
 else:
  lines.append('  zero:u64 = const() {"value":0}');last='zero';begin=0
 for i,child in enumerate(children[begin:],begin):
  lines += [f'  call{i}:u64 = call() {{"function":"{child}"}}',f'  sum{i}:u64 = int.add.wrap({last},call{i})'];last=f'sum{i}'
 lines += [f'  ret({last})','end'];return lines
def leaf(name,blocks,instructions):
 assert blocks>=2 and instructions>=blocks+1
 # Two constants in entry; distribute remaining additions across leaf blocks.
 parts=partition(instructions-2,blocks-1)
 assert min(parts)>=1
 lines=[f'fn {name}() -> (u64) effects(trap) entry(start)','block start()','  zero:u64 = const() {"value":0}','  one:u64 = const() {"value":1}','  jump b1(zero,one)']
 for i,count in enumerate(parts,1):
  lines.append(f'block b{i}(v{i}:u64,o{i}:u64)');last=f'v{i}'
  for j in range(count):
   cur=f'x{i}_{j}';lines.append(f'  {cur}:u64 = int.add.wrap({last},o{i})');last=cur
  lines.append(f'  ret({last})' if i==blocks-1 else f'  jump b{i+1}({last},o{i})')
 lines.append('end');return lines
def hierarchy(leaves,groups,total_blocks,total_instructions,compact=False):
 bn=partition(total_blocks-groups-1,leaves)
 root_instr=2*groups-1 if compact else 1+2*groups;group_instr=2*leaves-groups if compact else groups+2*leaves
 ins=partition(total_instructions-root_instr-group_instr,leaves)
 assert all(a>=2 and b>=a+1 for a,b in zip(bn,ins))
 group_sizes=partition(leaves,groups)
 lines=[PROFILE,'exports(probe)']+dispatcher('probe',[f'g{i}' for i in range(groups)],compact)
 off=0
 for g,n in enumerate(group_sizes):
  lines+=dispatcher(f'g{g}',[f'f{i}' for i in range(off,off+n)],compact);off+=n
 assert off==leaves
 for i,(b,n) in enumerate(zip(bn,ins)):lines+=leaf(f'f{i}',b,n)
 source=('\n'.join(lines)+'\n').encode();value=sum(n-2 for n in ins);counts=base.actual_counts(source)
 assert counts['functions']==leaves+groups+1 and counts['blocks']==total_blocks and counts['nonterminator_instructions']==total_instructions
 return source,value,{'leaf_blocks_min':min(bn),'leaf_blocks_max':max(bn),'leaf_instructions_min':min(ins),'leaf_instructions_max':max(ins),'group_size_min':min(group_sizes),'group_size_max':max(group_sizes),'compact_accumulation':compact}
def main():
 resource.setrlimit(resource.RLIMIT_CORE,(0,0))
 ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMP
 dec=R/'tests/hia_disjoint_ordinary_fixed_stack_decoder_v1.py';assert sha(dec.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf';sp=importlib.util.spec_from_file_location('stack',dec);sm=importlib.util.module_from_spec(sp);sp.loader.exec_module(sm);sm.NAMES={'probe'}
 fixture=R/'tests/fixtures/hia_disjoint_ordinary_stack_frontier_v1/guard.c';outcomes=[]
 cases=[]
 for label,gen,n in [('flat_block16',refine.partitioned_blocks,1536),('flat_instruction16',refine.partitioned_instructions,8192)]:
  source,value=gen(n);cases.append((label,source,value,{}))
 for label,leaves,groups,b,i in [('hierarchy64x8',64,8,1536,8192),('hierarchy96x8',96,8,1536,8192),('hierarchy117x10',117,10,1536,8192),('one_past_function',118,10,1536,8192),('one_past_block',117,10,1537,8192),('one_past_instruction',117,10,1536,8193)]:
  source,value,meta=hierarchy(leaves,groups,b,i);cases.append((label,source,value,meta))
 for label,leaves,groups in [('hierarchy_compact117x10',117,10),('hierarchy_compact116x11',116,11)]:
  source,value,meta=hierarchy(leaves,groups,1536,8192,compact=True);cases.append((label,source,value,meta))
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for label,source,value,meta in cases:
   counts=base.actual_counts(source);r,q=base.compile_case(comp,source)
   item={'label':label,'literal_counts':counts,'partition':meta,'source_bytes':len(source),'source_sha256':sha(source),'expected_value':value,'compiler_exit':r[0],'object_bytes':len(r[1]),'object_sha256':sha(r[1]),'stderr_sha256':sha(r[2]),'cold_equal':r==q}
   if r==q and r[0]==0:
    o=d/'probe.o';o.write_bytes(r[1]);so=d/'probe.so';run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',o,'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
    try:item['strict_static']=sm.analyze(so,counts['functions'])
    except AssertionError as e:item['strict_static_decoder_refusal']=str(e)
    (d/'consumer.c').write_text(f'#include <stdint.h>\nextern uint64_t probe(void);\nint main(void){{return probe()==UINT64_C({value})?0:2;}}\n')
    exe=d/'consumer';run('cc','-std=c11','-O2','-ffile-prefix-map='+str(d)+'=.','consumer.c','-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:probe.so','-o',exe,cwd=d)
    child=subprocess.run([str(exe)],capture_output=True,timeout=30);item['actual_normal_host_C_exit']=child.returncode;item['normal_host_elf_sha256']=sha(exe.read_bytes());assert child.returncode==0
    guard=d/'guard';run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.',f'-DEXPECTED={value}',fixture,'-L'+str(d),'-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:probe.so','-o',guard)
    ctrl=subprocess.run([str(guard),'controls'],capture_output=True,timeout=15);assert ctrl.returncode==0 and json.loads(ctrl.stdout)=={'actual_guard_fault_controls':2}
    g=subprocess.run([str(guard)],capture_output=True,timeout=15);item['actual_guard']={'exit':g.returncode,'stdout_sha256':sha(g.stdout),'stderr_sha256':sha(g.stderr),'independent_guard_fault_controls':2}
    if g.returncode==0:item['actual_guard']['observed']=json.loads(g.stdout)
    item['linked_elf_sha256']=sha(so.read_bytes());item['guard_elf_sha256']=sha(guard.read_bytes())
    for p in [o,so,exe,guard]:p.unlink()
   elif r==q and isinstance(r[0],int) and r[0]!=0 and not r[1]:item['actual_refusal']=True
   else:item['unclassified']=True
   outcomes.append(item)
 summary=[{'label':x['label'],'compiled':x['compiler_exit']==0,'strict_pass':x.get('strict_static',{}).get('engineering_pass'),'strict_formula':x.get('strict_static',{}).get('entries',{}).get('probe',{}).get('old_engineering_formula_bytes'),'guard_exit':x.get('actual_guard',{}).get('exit')} for x in outcomes]
 report={'schema':'hia-disjoint-ordinary-hierarchical-payload-v1','status':'OBSERVED_FIXED_SYNTHETIC_DESIGNS','compiler_sha256':base.COMP,'decoder_sha256':sha(dec.read_bytes()),'guard_source_sha256':sha(fixture.read_bytes()),'outcomes':outcomes,'summary':summary,'scope':'Generated ordinary deterministic scalar arithmetic only. Exact joint payload counts and fixed stack rule with independent actual guarded host caller. A qualified hierarchy is a feasible synthetic decomposition example, not a compiler correctness theorem, actual Linux workload, kernel/native driver operation or production.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps(summary))
if __name__=='__main__':main()
