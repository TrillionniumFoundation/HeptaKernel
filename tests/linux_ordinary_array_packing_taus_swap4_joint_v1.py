#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One exact reviewed numeric sort substitution in the prior six-object ordinary caller."""
import argparse,hashlib,importlib.util,json,re,subprocess,tempfile
from pathlib import Path
import linux_ordinary_array_packing_taus_joint_v1 as base
R=base.ROOT;run=base.run;sha=base.sha
S='4dab40f99dfc97d717ce808147123889bd9b1af7ee08abe3a2ae5858cf1575cf';O='c46b6fdf2385139cf19897b36104091eb0c9359b38f3b3b2db82aad103ec659b'
def main():
 p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--sort-root',type=Path,required=True);p.add_argument('--report',type=Path,required=True);a=p.parse_args();comp=a.compiler.resolve();assert sha(comp.read_bytes())==base.COMPILER
 raw=base.LOCK.read_bytes();assert sha(raw)==base.LOCK_SHA;lock=json.loads(raw);assert lock['new_choices']==[2,3,6,7,8,9]
 prior=R/'validation/native-linux-ordinary-array-packing-taus-joint-v1-20261224/report.json';assert sha(prior.read_bytes())=='e893ea405de4d5811573cf72b59f900322f9993826fe79186c144c464a005b96';r0=json.loads(prior.read_bytes());want=r0['profiles'][2]['ordinary_composition'];assert want['actual_calls']==1664
 proof=a.sort_root/'validation/native-linux-sort-s32-swap4-alt-v1-20261225/semantics_a.json';assert sha(proof.read_bytes())=='7ace1c2ad1b8369a7a866058b295400366709af029cd0f841e60e2189f193995';pr=json.loads(proof.read_bytes());assert pr['static_iteration_receipts'][0]['object_sha256']==O
 src=(a.sort_root/'src/linux_sort_s32_swap4_alt_v1.hepta').read_bytes();assert sha(src)==S
 with tempfile.TemporaryDirectory() as tmp:
  d=Path(tmp)
  for r in lock['inputs']:
   b=(R/r['path']).read_bytes();assert (len(b),sha(b))==(r['bytes'],r['sha256']);f=d/r['path'];f.parent.mkdir(parents=True,exist_ok=True);f.write_bytes(b)
  obj={};fns={}
  for i in lock['new_choices']:
   r=lock['inputs'][i];s=(d/r['path']).read_bytes();b=run(comp,input=s,env={'PATH':''});assert b==run(comp,input=s,env={'PATH':''}) and sha(b)==r['object_sha256'];obj[i]=d/(str(i)+'.o');obj[i].write_bytes(b);fns[i]=len(re.findall(rb'^fn ',s,re.M))
  assert src.splitlines()[:2]==(d/lock['inputs'][2]['path']).read_bytes().splitlines()[:2];b=run(comp,input=src,env={'PATH':''});assert b==run(comp,input=src,env={'PATH':''}) and sha(b)==O;obj[15]=d/'candidate.o';obj[15].write_bytes(b);fns[15]=len(re.findall(rb'^fn ',src,re.M))
  dec=d/lock['inputs'][14]['path'];sp=importlib.util.spec_from_file_location('stack',dec);m=importlib.util.module_from_spec(sp);sp.loader.exec_module(m);m.NAMES=base.NAMES
  data=[]
  for variant,choice in [('prior',lock['new_choices']),('swap4',[15,3,6,7,8,9])]:
   for order in ('forward','reverse'):
    inputs=choice if order=='forward' else choice[::-1];so=d/(variant+'-'+order+'.so');run('ld','-shared','-z','noexecstack','-Bsymbolic','--no-undefined',*[obj[i] for i in inputs],'-o',so);assert not run('nm','-u',so).strip() and b'There are no relocations' in run('readelf','-Wr',so)
    static=m.analyze(so,sum(fns[i] for i in choice));assert static['engineering_pass']==13 and static['engineering_hold']==0;guards=[]
    for i,calls in zip(range(10,14),(12,6,4,10)):
     name=f'{variant}-{order}-guard-{i}';g=d/(name+'.c');g.write_bytes((d/lock['inputs'][i]['path']).read_bytes());run('cc','-std=gnu11','-O2','-pthread','-ffile-prefix-map='+str(d)+'=.','-I.',g.name,'-L.','-Wl,-rpath,$ORIGIN','-Wl,--no-undefined','-l:'+so.name,'-o',name,cwd=d);actual=json.loads(run(d/name));assert actual['status']=='PASS' and actual['actual_calls']==calls and actual['guard_faults']==2 and actual['stack_bytes']==16384 and actual['caller_reserve_bytes']==4096;guards.append(actual)
    sm=base.smoke(so);assert sm==want
    ix=2 if order=='forward' else 3;old=r0['profiles'][ix];assert guards==old['actual_guard']
    if variant=='prior':assert sha(so.read_bytes())==old['library_sha256'] and static==old['fixed_frame_analysis']
    else:
     # Same conservative bound or better for every entry.
     assert all(static['entries'][k]['native_SP_excursion_bound']<=old['fixed_frame_analysis']['entries'][k]['native_SP_excursion_bound'] for k in base.NAMES)
    data.append({'variant':variant,'order':order,'library_sha256':sha(so.read_bytes()),'fixed_frame_analysis':static,'actual_guard':guards,'ordinary_composition':sm})
 report={'schema':'ordinary-array-packing-taus-swap4-joint-v1','status':'PASS_ONE_EXACT_LOCAL_VALUE_REPLACEMENT_ONLY','input_lock_sha256':base.LOCK_SHA,'prior_receipt_sha256':sha(prior.read_bytes()),'prior_sort_semantics_sha256':sha(proof.read_bytes()),'compiler_sha256':base.COMPILER,'replacement_source_sha256':S,'replacement_object_sha256':O,'unchanged_choice_indices':[3,6,7,8,9],'object_count_per_variant':6,'unique_exports':13,'profiles':data,'total_actual_composed_calls':sum(x['ordinary_composition']['actual_calls'] for x in data),'total_actual_guard_calls':sum(sum(g['actual_calls'] for g in x['actual_guard']) for x in data),'scope':'Original exact anonymous local numerical arrays and copied-value caller only; replaces only the previously reviewed sort object in same six-object local graph, other five source/object identities unchanged. All prior stack/bound/error guards retained. No kernel RNG, device, allocator, resource, physical data or production; synthetic composition is not stock KUnit.'}
 a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':report['status'],'actual_calls':report['total_actual_composed_calls'],'actual_guards':report['total_actual_guard_calls'],'strict_entries_per_profile':13}))
if __name__=='__main__':main()
