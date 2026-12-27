#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""116 physical exports; exact prior114 and only two new pure value replays."""
import argparse,contextlib,io,json,pathlib as P,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_loadavg_math_ilp32_values_v1_native as math_values
import test_linux_sysinfo64_large_values_v1_native as sysinfo
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v16-light-source-lock.json'

def main():
 p=argparse.ArgumentParser()
 for s in ('compiler','qemu-i386','loadavg-linux-root','sysinfo-linux-root','lp64-source','mips-root','qemu-mips64el','build'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True);compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve()
 iv=lambda p:core.ident(p.read_bytes())
 l=json.loads(LOCK.read_text())
 core.need(iv(ROOT/l['previous_lock'])==l['previous_lock_identity'] and iv(ROOT/l['previous_receipt'])==l['previous_receipt_identity'],'prior 114 identity')
 old=json.loads((ROOT/l['previous_lock']).read_text());prior=json.loads((ROOT/l['previous_receipt']).read_text())
 core.need(prior['provider']==l['previous_provider_identity'] and prior['exports']==l['previous_exports'],'prior qualification scope')
 core.need(iv(ROOT/old['previous_lock'])==old['previous_lock_identity'] and iv(ROOT/old['previous_receipt'])==old['previous_receipt_identity'],'prior v14 identity')
 core.repo_verify(ROOT,json.loads((ROOT/old['previous_lock']).read_text()))
 for bound in (old['new_input_identities'],l['new_input_identities']):
  for path,i in bound.items():core.need(iv(ROOT/path)==i,'candidate input identity: '+path)
 core.need(len(l['units'])==33 and len(l['expected_exports'])==116,'116 scope')
 core.tool(compiler,l['compiler_sha256']);core.tool(qemu,l['qemu_sha256'])
 providers=[core.provider(build/n,compiler,l) for n in ('cold_a','cold_b')];core.same_provider(*providers)
 common=iv(providers[0]['file']);object_ids={k:iv(v) for k,v in providers[0]['objects'].items()}
 for label,provider in zip(('a','b'),providers):
  out=build/f'previous114_{label}.so';core.link([provider['objects'][u] for u in l['previous_units']],out);core.check_roster(out,l['previous_exports']);core.need(iv(out)==l['previous_provider_identity'],'prior physical provider identity')
  core.need({k:iv(provider['objects'][k]) for k in l['previous_units']}==prior['objects'],'prior object identity')
 negatives={}
 for u in l['new_units']:
  name=u['name'];missing=build/('missing-'+name+'.so');core.link([v for k,v in providers[0]['objects'].items() if k!=name],missing);core.expect_refusal(lambda:core.check_roster(missing,l['expected_exports']),'wrong provider export roster');negatives[name]=True
 results={}
 for unit,mod,label,args in (
   (l['new_units'][0],math_values,'math',['--linux-root',str(a.loadavg_linux_root.resolve()),'--qemu-i386',str(qemu),'--lp64-source',str(a.lp64_source.resolve())]),
   (l['new_units'][1],sysinfo,'scale',['--linux-root',str(a.sysinfo_linux_root.resolve()),'--mips-root',str(a.mips_root.resolve()),'--qemu-mips64el',str(a.qemu_mips64el.resolve())])):
  name=unit['name'];symbol=unit['exports'][0];source=(ROOT/unit['source']).read_bytes();orig=mod.native;used=[]
  def positive(d,c,s):
   core.need(s==source and P.Path(c)==compiler and d.name in ('cold_a','cold_b'),'wrong new positive source/tool/cold')
   idx=0 if d.name=='cold_a' else 1;used.append(idx);provider=providers[idx]
   return provider['functions'][symbol],iv(provider['objects'][name]),iv(provider['file'])
  def inject_math(d,c,s,n,sym):
   if n==label:
    core.need(sym==symbol,'wrong new symbol');return positive(d,c,s)
   return orig(d,c,s,n,sym)
  def inject_sysinfo(d,c,s,n):
   if n==label:return positive(d,c,s)
   return orig(d,c,s,n)
  mod.native=inject_math if mod is math_values else inject_sysinfo
  last=sys.argv;out=build/name;out.mkdir();sys.argv=[mod.__file__,'--build',str(out),'--compiler',str(compiler),*args]
  try:
   with contextlib.redirect_stdout(io.StringIO()):mod.main()
  finally:mod.native=orig;sys.argv=last
  core.need(used==[0,1],'suite did not consume both actual linked providers')
  observed=json.loads((out/'receipt.json').read_text());baseline=json.loads((ROOT/unit['receipt']).read_text());baseline['provider']=common
  core.need(observed==baseline,'new original replay differs other than actual joint provider: '+name)
  results[name]={'actual_linked_provider_indices':used,'actual_joint_receipt':iv(out/'receipt.json'),'standalone_normalization':'provider only','exact_original_replay':True}
 result={'status':'PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','source_lock':iv(LOCK),'provider':common,'objects':object_ids,'exports':l['expected_exports'],'prior_114_reconstructed_exact_both':l['previous_provider_identity'],'prior_114_receipt':l['previous_receipt_identity'],'new_suites_only':results,'old_31_suites_reexecuted':False,'historical_full_replayed_exports':79,'full_current_116_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':negatives}
 (build/'receipt.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');print(json.dumps({'exports':len(result['exports']),'objects':len(object_ids),'provider':common,'new_suites_only':len(results)}))
if __name__=='__main__':main()
