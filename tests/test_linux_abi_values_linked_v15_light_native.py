#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""114 actual linked exports; replay only two new copied-value suites."""
import argparse,contextlib,io,json,pathlib as P,sys,ctypes as C
import test_linux_abi_values_linked_v1_native as core
import test_linux_sysinfo_loads_values_v1_native as av
import test_linux_loadavg_fields_ilp32_values_v1_native as fields
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v15-light-source-lock.json'

def main():
 p=argparse.ArgumentParser()
 for x in ('compiler','qemu-i386','sysinfo-linux-root','loadavg-linux-root','lp64-avenrun-source','lp64-fields-source','build'):p.add_argument('--'+x,type=P.Path,required=True)
 a=p.parse_args();compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
 l=json.loads(LOCK.read_text())
 iv=lambda p:core.ident(p.read_bytes())
 core.need(iv(ROOT/l['previous_lock'])==l['previous_lock_identity'] and iv(ROOT/l['previous_receipt'])==l['previous_receipt_identity'],'previous v14 identity mismatch')
 old=json.loads((ROOT/l['previous_lock']).read_text());prior=json.loads((ROOT/l['previous_receipt']).read_text());core.repo_verify(ROOT,old)
 core.need(prior['status']=='PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY' and prior['provider']==l['previous_provider_identity'] and prior['exports']==l['previous_exports'],'previous qualification mismatch')
 core.need(len(l['units'])==31 and len(l['expected_exports'])==114,'wrong 114 roster')
 for path,i in l['new_input_identities'].items():core.need(iv(ROOT/path)==i,'wrong new input '+path)
 core.tool(compiler,l['compiler_sha256']);core.tool(qemu,l['qemu_sha256'])
 providers=[core.provider(build/n,compiler,l) for n in ('cold_a','cold_b')];core.same_provider(*providers)
 common=iv(providers[0]['file']);object_ids={k:iv(v) for k,v in providers[0]['objects'].items()}
 for n,provider in zip(('a','b'),providers):
  out=build/f'previous112_{n}.so'
  core.link([provider['objects'][u] for u in l['previous_units']],out);core.check_roster(out,l['previous_exports']);core.need(iv(out)==l['previous_provider_identity'],'previous 112 provider changed')
  core.need({k:iv(provider['objects'][k]) for k in l['previous_units']}==prior['objects'],'previous object identity changed')
 # Physically omit one new object. The public symbol roster must refuse it.
 missing=build/'missing-fields.so';core.link([v for k,v in providers[0]['objects'].items() if k!='linux_loadavg_fields_ilp32_values_v1'],missing)
 core.expect_refusal(lambda:core.check_roster(missing,l['expected_exports']),'wrong provider export roster')
 missing2=build/'missing-avenrun.so';core.link([v for k,v in providers[0]['objects'].items() if k!='linux_sysinfo_avenrun_ilp32_values_v1'],missing2)
 core.expect_refusal(lambda:core.check_roster(missing2,l['expected_exports']),'wrong provider export roster')
 def positive(idx,unit,symbol,s,tool):
  u=next(u for u in l['new_units'] if u['name']==unit)
  core.need(s==(ROOT/u['source']).read_bytes() and P.Path(tool)==compiler,'wrong positive source/tool')
  provider=providers[idx]
  return provider['functions'][symbol],iv(provider['objects'][unit]),iv(provider['file'])
 results={}
 # Original standalone suite function unchanged; only its positive loader for
 # the new ILP32 object consumes the actual joint ELF. Existing LP64 peer and
 # compiled mutants remain original independent loaders.
 original=av.native;used=[];u='linux_sysinfo_avenrun_ilp32_values_v1';symbol='native_'+u
 def inject_av(d,c,s,name,sym):
  if name=='32':
   core.need(sym==symbol,'wrong AV symbol')
   core.need(d.name in ('cold_a','cold_b'),'unexpected AV cold directory');idx=0 if d.name=='cold_a' else 1;used.append(idx)
   return positive(idx,u,sym,s,c)
  return original(d,c,s,name,sym)
 argv=sys.argv;av.native=inject_av;out=build/'new_avenrun';out.mkdir()
 sys.argv=[av.__file__,'--linux-root',str(a.sysinfo_linux_root.resolve()),'--build',str(out),'--compiler',str(compiler),'--qemu-i386',str(qemu),'--lp64-source',str(a.lp64_avenrun_source.resolve())]
 try:
  with contextlib.redirect_stdout(io.StringIO()):av.main()
 finally:av.native=original;sys.argv=argv
 core.need(used==[0,1],'new avenrun did not consume both joint providers')
 r=json.loads((out/'receipt.json').read_text());baseline=json.loads((ROOT/l['new_units'][0]['receipt']).read_text());baseline['profiles']['32']['provider']=common
 core.need(r==baseline,'new avenrun original replay not identical except actual joint provider')
 results[u]={'actual_linked_provider_indices':used,'actual_joint_receipt':iv(out/'receipt.json'),'standalone_normalization':'profiles.32.provider only','exact_original_replay':True}
 # The field suite compares the two physical joint field providers and calls
 # the earlier ILP32 rounding provider too. Run twice, selecting a different
 # actual joint rounding provider each run.
 orig=fields.native;u2='linux_loadavg_fields_ilp32_values_v1';sym2='native_'+u2;receipts=[]
 for selected in (0,1):
  consumed=[]
  def inject_fields(d,c,s,name,sym):
   if name=='fields':
    core.need(sym==sym2 and d.name in ('cold_a','cold_b'),'wrong fields symbol or cold directory');idx=0 if d.name=='cold_a' else 1;consumed.append(('fields',idx))
    return positive(idx,u2,sym,s,c)
   if name=='avenrun':
    core.need(sym==symbol,'wrong chained AV symbol');consumed.append(('avenrun',selected));return positive(selected,u,sym,s,c)
   return orig(d,c,s,name,sym)
  fields.native=inject_fields;out=build/f'new_fields_{selected}';out.mkdir()
  sys.argv=[fields.__file__,'--linux-root',str(a.loadavg_linux_root.resolve()),'--build',str(out),'--compiler',str(compiler),'--qemu-i386',str(qemu),'--lp64-source',str(a.lp64_fields_source.resolve()),'--avenrun-source',str((ROOT/l['new_units'][0]['source']).resolve())]
  try:
   with contextlib.redirect_stdout(io.StringIO()):fields.main()
  finally:fields.native=orig;sys.argv=argv
  core.need(consumed==[('fields',0),('fields',1),('avenrun',selected)],'missing linked consumer')
  r=json.loads((out/'receipt.json').read_text());baseline=json.loads((ROOT/l['new_units'][1]['receipt']).read_text());baseline['provider']=common
  core.need(r==baseline,'new fields original replay differs except actual provider')
  receipts.append(iv(out/'receipt.json'))
 core.need(receipts[0]==receipts[1],'new field receipt differs after changing actual rounding provider')
 results[u2]={'actual_linked_fields_indices':[0,1],'actual_linked_rounding_provider_indices':[0,1],'actual_joint_receipt':receipts[0],'standalone_normalization':'provider only','exact_original_replay':True}
 result={'status':'PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','source_lock':iv(LOCK),'provider':common,'objects':object_ids,'exports':l['expected_exports'],'prior_112_reconstructed_exact_both':l['previous_provider_identity'],'prior_112_receipt':l['previous_receipt_identity'],'new_suites_only':results,'old_29_suites_reexecuted':False,'historical_full_replayed_exports':79,'full_current_114_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':{'missing_avenrun':True,'missing_fields':True}}
 (build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'exports':len(result['exports']),'objects':len(object_ids),'provider':common,'new_suites_only':len(results)}))
if __name__=='__main__':main()
