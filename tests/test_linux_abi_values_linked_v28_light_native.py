#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""170 active ordinary copied values, prior168 physical rebuild, bounded separate target suites."""
import argparse,contextlib,io,json,pathlib as P,sys,subprocess as S,os
import test_linux_abi_values_linked_v1_native as core
import test_linux_abi_values_linked_v17_light_native as bounded
import test_linux_abi_values_linked_v18_light_native as scoped
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v28-light-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
def guard(build):
 bounded.guard(build);st=os.statvfs(build);core.need(st.f_bavail*st.f_frsize>=5.3*1024**3,'incremental resource floor')
def main():
 p=argparse.ArgumentParser()
 for s in ('compiler','qemu-i386','build'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=False);guard(build);c=a.compiler.resolve();l=json.loads(LOCK.read_text());cursor=l
 for v in (27,26,25,24,23,22,21,20,19,18,17,16,15,14):
  core.need(iv(ROOT/cursor['previous_lock'])==cursor['previous_lock_identity'] and iv(ROOT/cursor['previous_receipt'])==cursor['previous_receipt_identity'],'historical lock/receipt identity')
  cursor=json.loads((ROOT/cursor['previous_lock']).read_text())
  for path,i in cursor.get('new_input_identities',{}).items():core.need(iv(ROOT/path)==i,'historical new input '+path)
 core.repo_verify(ROOT,cursor);prior=json.loads((ROOT/l['previous_receipt']).read_text())
 core.need(prior['provider']==l['previous_provider_identity'] and prior['active_symbols']==l['previous_exports'],'prior active168 scope mismatch')
 for path,i in l['new_input_identities'].items():core.need(iv(ROOT/path)==i,'new source identity '+path)
 core.need(len(l['units'])==53 and len(l['expected_exports'])==170 and not set(l['retired_old_names']).intersection(l['expected_exports']),'wrong active roster')
 core.tool(c,l['compiler_sha256']);core.tool(a.qemu_i386.resolve(),l['qemu_sha256'])
 ps=[scoped.provider(build/n,c,l) for n in ('cold_a','cold_b')];core.same_provider(*ps);guard(build)
 common=iv(ps[0]['file']);objids={k:iv(v) for k,v in ps[0]['objects'].items()}
 core.need(ps[0]['exact_imports']==ps[1]['exact_imports']==prior['exact_internal_import_bindings'],'prior exact bindings changed')
 for label,pp in zip(('a','b'),ps):
  path=build/f'previous168_{label}.so';core.link([pp['objects'][u] for u in l['previous_units']],path);core.check_roster(path,l['previous_exports'])
  core.need(iv(path)==l['previous_provider_identity'],'prior active168 actual provider identity')
  core.need({k:iv(pp['objects'][k]) for k in l['previous_units']}==prior['active_objects'],'prior corrected object identities changed')
 guard(build);negdir=build/'negative_controls';negdir.mkdir();neg={};objs=ps[0]['objects']
 for u in l['new_units']:
  name=u['name'];missing=negdir/('missing-'+name+'.so');core.link([v for k,v in objs.items() if k!=name],missing)
  neg[name]={'refusal':core.expect_refusal(lambda:core.check_roster(missing,l['expected_exports']),'wrong provider export roster'),'candidate':iv(missing)}
 for u in l['units']:
  if not u.get('one_allowed_import'):continue
  name=u['name'];dep=u['prior_unit'];missing=negdir/('missing-dep-'+name+'.so')
  try:core.link([v for k,v in objs.items() if k!=dep],missing)
  except S.CalledProcessError as e:
   core.need(u['one_allowed_import'].encode() in e.stderr,'unexpected linker refusal');neg[name]={'actual_ld_rc':e.returncode}
  else:raise AssertionError('missing exact dependency accepted')
 guard(build);(negdir/'receipt.json').write_text(json.dumps(neg,sort_keys=True,indent=2)+'\n');na=bounded.archive_generated(build,negdir);guard(build)

 r={'status':'PASS_PHYSICAL_LINK_AND_PRIOR168_IDENTITY_ONLY','source_lock':iv(LOCK),'provider':common,'active_objects':objids,'active_symbols':l['expected_exports'],'exact_internal_import_bindings':ps[0]['exact_imports'],'prior_active168_reconstructed_exact_both':l['previous_provider_identity'],'prior_active168_receipt':l['previous_receipt_identity'],'retired_old_names_remain_excluded':l['retired_old_names'],'new_target_suites_in_linked_provider':'HOLD_PENDING_SEPARATE_BOUNDED_STAGE','historical_full_replayed_exports':79,'full_current_170_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':neg,'negative_archive':na,'artifact_budget_bytes':bounded.BUDGET,'observed_max_guarded_build_bytes_before_receipt':bounded.PEAK}
 (build/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(build);print(json.dumps({'active_symbols':len(r['active_symbols']),'active_objects':len(objids),'provider':common,'retained_build_bytes':bounded.size(build)}))
if __name__=='__main__':main()
