#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""135 active corrected copied values; v20 physical old fixture roster rebuilt separately."""
import argparse,contextlib,io,json,pathlib as P,sys,os,subprocess as S
import test_linux_abi_values_linked_v1_native as core
import test_linux_abi_values_linked_v17_light_native as bounded
import test_linux_abi_values_linked_v18_light_native as scoped
import test_linux_sparc64_compat_rusage_be_values_v2_native as rusage
import test_linux_sparc64_itimerval_be_values_v2_native as itimerval
import test_linux_sparc64_time_be_values_v1_native as raw
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v21-corrected-source-lock.json';iv=lambda p:core.ident(p.read_bytes())
def guard(build):
 bounded.guard(build);st=os.statvfs(build);core.need(st.f_bavail*st.f_frsize>=5.3*1024**3,'incremental resource floor')
def main():
 p=argparse.ArgumentParser()
 for s in ('compiler','qemu-i386','qemu-sparc64','sparc-root','sparc-compat-header','uapi-root','rusage-linux-root','itimerval-linux-root','endian-source','build'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=False);guard(build);c=a.compiler.resolve();l=json.loads(LOCK.read_text());cursor=l
 for v in (20,19,18,17,16,15,14):
  core.need(iv(ROOT/cursor['previous_lock'])==cursor['previous_lock_identity'] and iv(ROOT/cursor['previous_receipt'])==cursor['previous_receipt_identity'],'historical lock/receipt identity')
  cursor=json.loads((ROOT/cursor['previous_lock']).read_text())
  for path,i in cursor.get('new_input_identities',{}).items():core.need(iv(ROOT/path)==i,'historical new input '+path)
 core.repo_verify(ROOT,cursor);prior=json.loads((ROOT/l['previous_receipt']).read_text())
 core.need(prior['provider']==l['previous_provider_identity'] and prior['exports']==l['previous_exports'],'prior v20 scope mismatch')
 for path,i in l['new_input_identities'].items():core.need(iv(ROOT/path)==i,'replacement source '+path)
 retired=set(n for u in l['retired_units'] for n in u['exports']);quarantine=json.loads((ROOT/'compatibility/linux-abi-value-sparc64-old-timeval-quarantine-v1.json').read_text());core.need(set(quarantine['quarantined_exports'])<=retired,'quarantine missing')
 core.need(len(l['expected_exports'])==135 and len(l['units'])==43 and not retired.intersection(l['expected_exports']),'wrong active corrected roster')
 core.tool(c,l['compiler_sha256']);core.tool(a.qemu_i386.resolve(),l['qemu_sha256'])
 ps=[scoped.provider(build/n,c,l) for n in ('cold_a','cold_b')];core.same_provider(*ps);guard(build)
 common=iv(ps[0]['file']);ids={k:iv(v) for k,v in ps[0]['objects'].items()}
 core.need(ps[0]['exact_imports']==ps[1]['exact_imports']==prior['exact_internal_import_bindings'],'prior exact bindings changed')
 # Keep historical v20 physical provider evidence independent of active
 # qualification. Recompile the two retired objects into separate locations
 # and link with the same actual cold common objects in exact old order.
 historic=[]
 for label,pp in zip(('historical_a','historical_b'),ps):
  d=build/label;d.mkdir();objects=dict(pp['objects'])
  for u in l['retired_units']:
   o=d/(u['name']+'.o');core.compile_obj(c,(ROOT/u['source']).read_bytes(),o);core.need(iv(o)==u['object_identity'],'wrong retired object identity');objects[u['name']]=o
  old_order=[objects[u['name']] for u in l['previous_units']]
  old_ids={u['name']:iv(objects[u['name']]) for u in l['previous_units']}
  core.need(old_ids==prior['objects'],'old physical objects differ')
  so=d/'provider.so';core.link(old_order,so);core.need(iv(so)==l['previous_provider_identity'] and scoped.symbols(so,True)==l['previous_exports'] and scoped.undefined(so)==[],'old physical v20 provider differs')
  historic.append({'file':so,'objects':objects})
 guard(build);negdir=build/'negative_controls';negdir.mkdir();neg={};objs=ps[0]['objects']
 for u in l['replacement_units']:
  name=u['name'];missing=negdir/('missing-'+name+'.so');core.link([v for k,v in objs.items() if k!=name],missing)
  neg[name]={'missing':core.expect_refusal(lambda:core.check_roster(missing,l['expected_exports']),'wrong provider export roster')}
  wrong=negdir/('retired-instead-'+name+'.so')
  core.link([historic[0]['objects'][u['replaces']] if k==name else v for k,v in objs.items()],wrong)
  neg[name]['retired_replacement']=core.expect_refusal(lambda:core.check_roster(wrong,l['expected_exports']),'wrong provider export roster')
  neg[name]['wrong_candidate_identity']=iv(wrong)
 guard(build);(negdir/'receipt.json').write_text(json.dumps(neg,sort_keys=True,indent=2)+'\n');na=bounded.archive_generated(build,negdir);guard(build)
 results={}
 for u,mod,root in zip(l['replacement_units'],(rusage,itimerval),(a.rusage_linux_root,a.itimerval_linux_root)):
  name=u['name'];src=(ROOT/u['source']).read_bytes();out=build/name;used=[];original=raw.native
  def patched(d,tool,s,names,expected=None):
   if d.name in ('cold_a','cold_b'):
    core.need(tool==c and s==src and names==u['exports'] and expected is None,'wrong replacement source/tool/roster');idx=0 if d.name=='cold_a' else 1;pp=ps[idx];used.append(idx)
    return {n:pp['functions'][n] for n in names},iv(pp['objects'][name]),iv(pp['file']),pp['library']
   return original(d,tool,s,names,expected)
  args=['--sparc-compat-header',str(a.sparc_compat_header.resolve()),'--endian-source',str(a.endian_source.resolve())] if mod is rusage else []
  raw.native=patched;last=sys.argv;sys.argv=[mod.__file__,'--linux-root',str(root.resolve()),'--uapi-root',str(a.uapi_root.resolve()),'--compiler',str(c),'--sparc-root',str(a.sparc_root.resolve()),'--qemu-sparc64',str(a.qemu_sparc64.resolve()),'--build',str(out),*args]
  try:
   with contextlib.redirect_stdout(io.StringIO()):mod.main()
  finally:sys.argv=last;raw.native=original
  core.need(used==[0,1],'replacement suite did not consume both joint providers')
  observed=json.loads((out/'receipt.json').read_text());base=json.loads((ROOT/u['receipt']).read_text());base['provider']=common
  core.need(observed==base,'replacement actual target replay differs except provider '+name)
  guard(build);ar=bounded.archive_generated(build,out);guard(build)
  results[name]={'actual_joint_receipt':iv(out/'receipt.json'),'actual_linked_provider_indices':used,'exact_original_replay':True,'standalone_normalization':'provider only','generated_archive':ar}
 r={'status':'PASS_CORRECTED_ACTIVE_LIGHTWEIGHT_LINK_AND_REPLACEMENT_SUITES_ONLY','source_lock':iv(LOCK),'active_symbols':l['expected_exports'],'active_objects':ids,'provider':common,'exact_internal_import_bindings':ps[0]['exact_imports'],'historical_v20_physical_reconstructed_exact_both':l['previous_provider_identity'],'historical_v20_semantic_target_qualification':'NOT_ADMITTED_THREE_QUARANTINED_NAMES','quarantined_names_excluded_from_active':quarantine['quarantined_exports'],'retired_compat_names_requalified_by_replacement':sorted(retired-set(quarantine['quarantined_exports'])),'retired_old_symbols_not_active':sorted(retired),'replacement_suites_only':results,'common_41_suites_reexecuted':False,'historical_full_replayed_exports':79,'full_current_135_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':neg,'negative_archive':na,'artifact_budget_bytes':bounded.BUDGET,'observed_max_guarded_build_bytes_before_receipt':bounded.PEAK}
 (build/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');guard(build);print(json.dumps({'active_symbols':len(r['active_symbols']),'active_objects':len(ids),'provider':common,'retired_symbols':len(retired),'retained_build_bytes':bounded.size(build)}))
if __name__=='__main__':main()
