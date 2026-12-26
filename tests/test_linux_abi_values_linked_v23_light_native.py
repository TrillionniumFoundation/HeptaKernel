#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""160 active ordinary copied values, prior144 physical rebuild, 2 new original target suites."""
import argparse,contextlib,io,json,pathlib as P,sys,subprocess as S,os
import test_linux_abi_values_linked_v1_native as core
import test_linux_abi_values_linked_v17_light_native as bounded
import test_linux_abi_values_linked_v18_light_native as scoped
import test_linux_m68k_compact_time_be_values_v1_native as m68k
import test_linux_padded32_time_le_values_v1_native as padded
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v23-light-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
def guard(build):
 bounded.guard(build);st=os.statvfs(build);core.need(st.f_bavail*st.f_frsize>=5.3*1024**3,'incremental resource floor')
def main():
 p=argparse.ArgumentParser()
 for s in ('compiler','qemu-i386','qemu-m68k','qemu-mipsel','m68k-root','mips-root','m68k-headers','mips-headers','linux-root','build'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=False);guard(build);c=a.compiler.resolve();l=json.loads(LOCK.read_text());cursor=l
 for v in (22,21,20,19,18,17,16,15,14):
  core.need(iv(ROOT/cursor['previous_lock'])==cursor['previous_lock_identity'] and iv(ROOT/cursor['previous_receipt'])==cursor['previous_receipt_identity'],'historical lock/receipt identity')
  cursor=json.loads((ROOT/cursor['previous_lock']).read_text())
  for path,i in cursor.get('new_input_identities',{}).items():core.need(iv(ROOT/path)==i,'historical new input '+path)
 core.repo_verify(ROOT,cursor);prior=json.loads((ROOT/l['previous_receipt']).read_text())
 core.need(prior['provider']==l['previous_provider_identity'] and prior['active_symbols']==l['previous_exports'],'prior active144 scope mismatch')
 for path,i in l['new_input_identities'].items():core.need(iv(ROOT/path)==i,'new source identity '+path)
 core.need(len(l['units'])==47 and len(l['expected_exports'])==160 and not set(l['retired_old_names']).intersection(l['expected_exports']),'wrong active roster')
 core.tool(c,l['compiler_sha256']);core.tool(a.qemu_i386.resolve(),l['qemu_sha256'])
 ps=[scoped.provider(build/n,c,l) for n in ('cold_a','cold_b')];core.same_provider(*ps);guard(build)
 common=iv(ps[0]['file']);objids={k:iv(v) for k,v in ps[0]['objects'].items()}
 core.need(ps[0]['exact_imports']==ps[1]['exact_imports']==prior['exact_internal_import_bindings'],'prior exact bindings changed')
 for label,pp in zip(('a','b'),ps):
  path=build/f'previous144_{label}.so';core.link([pp['objects'][u] for u in l['previous_units']],path);core.check_roster(path,l['previous_exports'])
  core.need(iv(path)==l['previous_provider_identity'],'prior active144 actual provider identity')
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
 results={}
 for u,mod,root in zip(l['new_units'],(m68k,padded),(a.linux_root,a.linux_root)):
  name=u['name'];src=(ROOT/u['source']).read_bytes();out=build/name;used=[];original=raw.native
  def patched(d,tool,s,names,expected=None):
   if d.name in ('cold_a','cold_b'):
    core.need(tool==c and s==src and names==u['exports'] and expected is None,'wrong positive source/tool/roster')
    idx=0 if d.name=='cold_a' else 1;pp=ps[idx];used.append(idx)
    return {n:pp['functions'][n] for n in names},iv(pp['objects'][name]),iv(pp['file']),pp['library']
   return original(d,tool,s,names,expected)
  if mod is m68k:args=['--m68k-root',str(a.m68k_root.resolve()),'--qemu-m68k',str(a.qemu_m68k.resolve()),'--headers',str(a.m68k_headers.resolve())]
  else:args=['--mips-root',str(a.mips_root.resolve()),'--qemu-mipsel',str(a.qemu_mipsel.resolve()),'--headers',str(a.mips_headers.resolve())]
  raw.native=patched;last=sys.argv;sys.argv=[mod.__file__,'--linux-root',str(root.resolve()),'--compiler',str(c),'--build',str(out),*args]
  try:
   with contextlib.redirect_stdout(io.StringIO()):mod.main()
  finally:sys.argv=last;raw.native=original
  core.need(used==[0,1],'new suite missing actual joint providers')
  observed=json.loads((out/'receipt.json').read_text());base=json.loads((ROOT/u['receipt']).read_text());base['provider']=common
  core.need(observed==base,'new original replay differs except joint provider '+name)
  guard(build);ar=bounded.archive_generated(build,out);guard(build)
  results[name]={'actual_linked_provider_indices':used,'actual_joint_receipt':iv(out/'receipt.json'),'exact_original_replay':True,'standalone_normalization':'provider only','generated_archive':ar}
 r={'status':'PASS_CORRECTED_ACTIVE_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','source_lock':iv(LOCK),'provider':common,'active_objects':objids,'active_symbols':l['expected_exports'],'exact_internal_import_bindings':ps[0]['exact_imports'],'prior_active144_reconstructed_exact_both':l['previous_provider_identity'],'prior_active144_receipt':l['previous_receipt_identity'],'retired_old_names_remain_excluded':l['retired_old_names'],'new_suites_only':results,'old_45_suites_reexecuted':False,'historical_full_replayed_exports':79,'full_current_160_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':neg,'negative_archive':na,'artifact_budget_bytes':bounded.BUDGET,'observed_max_guarded_build_bytes_before_receipt':bounded.PEAK}
 (build/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(build);print(json.dumps({'active_symbols':len(r['active_symbols']),'active_objects':len(objids),'provider':common,'new_suites_only':len(results),'retained_build_bytes':bounded.size(build)}))
if __name__=='__main__':main()
