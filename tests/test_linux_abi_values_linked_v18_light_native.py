#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""122 actual ordinary copied values, three new original C suites only.
Two exact scoped internal imports; no change to historical no-undefined gates."""
import argparse,contextlib,ctypes as C,io,json,pathlib as P,re,subprocess as S,sys
import test_linux_abi_values_linked_v1_native as core
import test_linux_abi_values_linked_v17_light_native as bounded
import test_linux_mips64_compat_rlimit_values_v1_native as mips
import test_linux_sparc64_compat_statfs64_values_v1_native as sparc64
import test_linux_sparc64_compat_statfs32_values_v1_native as sparc32
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v18-light-source-lock.json'
iv=lambda p:core.ident(p.read_bytes())
def symbols(path,dynamic=False):
 rows=core.run(['nm','-D' if dynamic else '-g','--defined-only',path]).decode().splitlines();out=[]
 for row in rows:
  m=re.fullmatch(r'[0-9a-fA-F]+\s+T\s+(\S+)',row.strip());core.need(m is not None,'unexpected defined symbol');out.append(m[1])
 core.need(len(out)==len(set(out)),'duplicate symbol')
 return sorted(out)
def undefined(path):
 rows=core.run(['nm','-u',path]).decode().splitlines();out=[]
 for row in rows:
  m=re.fullmatch(r'U\s+(\S+)',row.strip());core.need(m is not None,'unexpected undefined symbol type');out.append(m[1])
 return sorted(out)
def bind(lock,objects):
 owners={};observed={}
 for u in lock['units']:
  name=u['name'];o=objects[name];core.need(iv(o)==u['object_identity'],'exact object identity: '+name)
  actual=symbols(o);core.need(actual==sorted(u['exports']),'object export identity: '+name)
  for s in actual:
   core.need(s not in owners,'duplicate symbol owner: '+s);owners[s]=name
 for u in lock['units']:
  name=u['name'];o=objects[name];imports=undefined(o)
  declared=re.findall(r'^import (\S+)\(', (ROOT/u['source']).read_text(),re.M)
  allowed=[u['one_allowed_import']] if u.get('one_allowed_import') else []
  core.need(imports==allowed==declared,'unreviewed import: '+name)
  for s in imports:
   p=u['prior_unit'];core.need(owners.get(s)==p,'wrong exact import owner: '+s)
   core.need(iv(objects[p])==u['prior_object_identity'],'wrong exact import object: '+s)
   core.need('import '+s+'(readbuf,mutbuf) -> (u64) effects(read,write,trap)' in (ROOT/u['source']).read_text(),'wrong typed import')
   observed[s]={'consumer':name,'provider':p,'provider_identity':iv(objects[p])}
 core.need(sorted(owners)==lock['expected_exports'],'wrong aggregate roster')
 return observed
def provider(d,compiler,l):
 d.mkdir();objects={}
 for u in l['units']:
  name=u['name'];o=d/(name+'.o');src=(ROOT/u['source']).read_bytes()
  if u.get('one_allowed_import'):
   o.write_bytes(core.run([compiler],input=src,env={'PATH':''}))
   hdr=core.run(['readelf','-Wh',o]).decode()
   core.need('REL (Relocatable file)' in hdr and 'Advanced Micro Devices X86-64' in hdr,'wrong native object target')
  else:core.compile_obj(compiler,src,o)
  core.need(iv(o)==u['object_identity'],'wrong object identity before link: '+name);objects[name]=o
 imports=bind(l,objects);out=d/'provider.so';core.link(list(objects.values()),out)
 core.need(undefined(out)==[] and symbols(out,True)==l['expected_exports'],'final provider unresolved or wrong roster')
 lib=C.CDLL(str(out));fs={}
 for name in l['expected_exports']:
  f=getattr(lib,name);f.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];f.restype=C.c_uint64;fs[name]=f
 return {'file':out,'objects':objects,'functions':fs,'library':lib,'exact_imports':imports}
def main():
 p=argparse.ArgumentParser()
 for s in ('compiler','qemu-i386','qemu-mipsel','qemu-mipsn32el','qemu-mips64el','qemu-sparc64','mips-root','sparc-root','mips-linux-root','sparc64-linux-root','sparc32-linux-root','build'):p.add_argument('--'+s,type=P.Path,required=True)
 a=p.parse_args();build=a.build.resolve();build.mkdir(parents=True,exist_ok=False);bounded.guard(build);compiler=a.compiler.resolve();l=json.loads(LOCK.read_text())
 cursor=l
 for version in (17,16,15,14):
  core.need(iv(ROOT/cursor['previous_lock'])==cursor['previous_lock_identity'] and iv(ROOT/cursor['previous_receipt'])==cursor['previous_receipt_identity'],'historical lock/receipt identity')
  cursor=json.loads((ROOT/cursor['previous_lock']).read_text())
  for path,i in cursor.get('new_input_identities',{}).items():core.need(iv(ROOT/path)==i,'historical new input '+path)
 core.repo_verify(ROOT,cursor)
 prior=json.loads((ROOT/l['previous_receipt']).read_text())
 core.need(prior['provider']==l['previous_provider_identity'] and prior['exports']==l['previous_exports'],'prior119 scope mismatch')
 for path,i in l['new_input_identities'].items():core.need(iv(ROOT/path)==i,'new source identity: '+path)
 core.need(len(l['units'])==39 and len(l['expected_exports'])==122,'wrong 122 scope')
 core.tool(compiler,l['compiler_sha256']);core.tool(a.qemu_i386.resolve(),l['qemu_sha256'])
 ps=[provider(build/n,compiler,l) for n in ('cold_a','cold_b')];core.same_provider(*ps);bounded.guard(build)
 common=iv(ps[0]['file']);objids={k:iv(v) for k,v in ps[0]['objects'].items()}
 core.need(ps[0]['exact_imports']==ps[1]['exact_imports'] and len(ps[0]['exact_imports'])==2,'cold import identity')
 for label,pp in zip(('a','b'),ps):
  path=build/f'previous119_{label}.so';core.link([pp['objects'][u] for u in l['previous_units']],path);core.check_roster(path,l['previous_exports'])
  core.need(iv(path)==l['previous_provider_identity'],'prior119 actual provider identity')
  core.need({k:iv(pp['objects'][k]) for k in l['previous_units']}==prior['objects'],'prior119 object identities changed')
 bounded.guard(build);negdir=build/'negative_controls';negdir.mkdir();neg={};objs=ps[0]['objects']
 for u in l['new_units']:
  name=u['name'];missing=negdir/('missing-'+name+'.so');core.link([v for k,v in objs.items() if k!=name],missing)
  neg[name]={'missing_new_object':core.expect_refusal(lambda:core.check_roster(missing,l['expected_exports']),'wrong provider export roster'),'candidate':iv(missing)}
  if u['one_allowed_import']:
   dep=u['prior_unit'];missing=negdir/('missing-dep-'+name+'.so')
   try:core.link([v for k,v in objs.items() if k!=dep],missing)
   except S.CalledProcessError as e:
    core.need(u['one_allowed_import'].encode() in e.stderr,'unexpected linker refusal')
    neg[name]['missing_dependency_actual_ld_rc']=e.returncode
   else:raise AssertionError('link accepted missing exact dependency')
   wrong=json.loads(json.dumps(l));next(w for w in wrong['units'] if w['name']==name)['prior_unit']='linux_mips32_rlimit_values_v1'
   neg[name]['wrong_owner']=core.expect_refusal(lambda:bind(wrong,objs),'wrong exact import owner')
 bounded.guard(build);(negdir/'receipt.json').write_text(json.dumps(neg,sort_keys=True,indent=2)+'\n');negarchive=bounded.archive_generated(build,negdir)
 results={}
 # Complete original tests, only replace their positive native library loader;
 # all original source checks, C compiles, QEMU cases, guards and mutants remain.
 for unit,mod,root,prior_key in zip(l['new_units'],(mips,sparc64,sparc32),(a.mips_linux_root,a.sparc64_linux_root,a.sparc32_linux_root),('prior_mips32','prior_s390','prior_compat32')):
  name=unit['name'];symbol=unit['export'];src=(ROOT/unit['source']).read_bytes();old=(ROOT/unit['prior_source']).read_bytes();out=build/name;used=[]
  sl=json.loads((ROOT/unit['source_lock']).read_text());wanted=sl[prior_key]['object']
  if mod is mips:
   names=['native_linux_mips32_rlimit_native_to_rlim64_values_v1',symbol,'native_linux_mips32_rlimit_rlim64_to_native_values_v1']
   args=['--mips-root',str(a.mips_root.resolve()),'--qemu-mips64el',str(a.qemu_mips64el.resolve()),'--qemu-mipsel',str(a.qemu_mipsel.resolve()),'--qemu-mipsn32el',str(a.qemu_mipsn32el.resolve())]
  else:
   names=[symbol,unit['one_allowed_import']];args=['--sparc-root',str(a.sparc_root.resolve()),'--qemu-sparc64',str(a.qemu_sparc64.resolve())]
  original=mod.linked
  def patched(d,c,s,o,want):
   if d.name in ('cold_a','cold_b'):
    core.need(s==src and o==old and P.Path(c)==compiler and want==wanted,'wrong new positive inputs')
    idx=0 if d.name=='cold_a' else 1;pp=ps[idx];used.append(idx)
    core.need(iv(pp['objects'][unit['prior_unit']])==wanted,'wrong prior dependency object')
    return [pp['functions'][n] for n in names],iv(pp['objects'][name]),iv(pp['file'])
   return original(d,c,s,o,want)
  mod.linked=patched;last=sys.argv;sys.argv=[mod.__file__,'--linux-root',str(root.resolve()),'--build',str(out),'--compiler',str(compiler),*args]
  try:
   with contextlib.redirect_stdout(io.StringIO()):mod.main()
  finally:sys.argv=last;mod.linked=original
  core.need(used==[0,1],'new suite did not use both actual joint providers')
  observed=json.loads((out/'receipt.json').read_text());baseline=json.loads((ROOT/unit['receipt']).read_text());baseline['provider']=common
  core.need(observed==baseline,'new original replay differs except joint provider: '+name)
  bounded.guard(build);archived=bounded.archive_generated(build,out)
  results[name]={'actual_linked_provider_indices':used,'actual_joint_receipt':iv(out/'receipt.json'),'exact_original_replay':True,'standalone_normalization':'provider only','actual_prior_object':wanted,'generated_archive':archived}
 r={'status':'PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','source_lock':iv(LOCK),'provider':common,'objects':objids,'exports':l['expected_exports'],'exact_internal_import_bindings':ps[0]['exact_imports'],'prior_119_reconstructed_exact_both':l['previous_provider_identity'],'prior_119_receipt':l['previous_receipt_identity'],'new_suites_only':results,'old_36_suites_reexecuted':False,'historical_full_replayed_exports':79,'full_current_122_historical_replay':'HOLD','actual_api_syscalls_executed':False,'default_dispatch_changed':False,'negative_controls':neg,'negative_archive':negarchive,'artifact_budget_bytes':bounded.BUDGET,'observed_max_guarded_build_bytes_before_receipt':bounded.PEAK}
 (build/'receipt.json').write_text(json.dumps(r,sort_keys=True,indent=2)+'\n');bounded.guard(build);print(json.dumps({'exports':len(r['exports']),'objects':len(objids),'provider':common,'new_suites_only':len(results),'retained_build_bytes':bounded.size(build)}))
if __name__=='__main__':main()
