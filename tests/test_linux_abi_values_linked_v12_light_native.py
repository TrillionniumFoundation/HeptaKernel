#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Resource-bounded 108-export physical link + exact previous 79/89/95 images + only two new-suite replay.
Full historical 108-export regression is deliberately HOLD, not performed here.
"""
import argparse,contextlib,io,json,pathlib as P,sys,ctypes as C
import test_linux_abi_values_linked_v1_native as core
ROOT=core.ROOT;LOCK=ROOT/'compatibility/linux-abi-values-linked-v12-light-source-lock.json'
def main():
 p=argparse.ArgumentParser();p.add_argument('--linux-root',type=P.Path,required=True);p.add_argument('--compiler',type=P.Path,required=True);p.add_argument('--qemu-i386',type=P.Path,required=True);p.add_argument('--mips-root',type=P.Path,required=True);p.add_argument('--mips-lib',type=P.Path,required=True);p.add_argument('--qemu-mips64el',type=P.Path,required=True);p.add_argument('--build',type=P.Path,required=True);a=p.parse_args();linux=a.linux_root.resolve();compiler=a.compiler.resolve();qemu=a.qemu_i386.resolve();build=a.build.resolve();build.mkdir(parents=True,exist_ok=True)
 lock=json.loads(LOCK.read_text());core.repo_verify(ROOT,lock)
 for version in range(1,10):core.need(core.ident((ROOT/f'compatibility/linux-abi-values-linked-v{version}-source-lock.json').read_bytes())==lock[f'historical_v{version}_source_lock'],'wrong historical source lock')
 oldpath=ROOT/'compatibility/linux-abi-values-linked-v9-local-receipt.json';core.need(core.ident(oldpath.read_bytes())==lock['historical_v9_full_receipt'],'wrong previous full receipt');prior=json.loads(oldpath.read_text());core.need(prior['status']=='PASS' and prior['exports']==lock['previous_qualified_exports'],'wrong previous full qualification')
 lightpath=ROOT/'compatibility/linux-abi-values-linked-v10-light-local-receipt.json';core.need(core.ident(lightpath.read_bytes())==lock['historical_v10_light_receipt'],'wrong previous light receipt');light=json.loads(lightpath.read_text());core.need(light['status']=='PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY' and light['exports']==lock['previous_light_exports'],'wrong previous light qualification');core.need(core.ident((ROOT/'compatibility/linux-abi-values-linked-v10-light-source-lock.json').read_bytes())==lock['historical_v10_light_source_lock'],'wrong v10-light lock')
 light95path=ROOT/'compatibility/linux-abi-values-linked-v11-light-local-receipt.json';core.need(core.ident(light95path.read_bytes())==lock['historical_v11_light_receipt'],'wrong previous95 light receipt');light95=json.loads(light95path.read_text());core.need(light95['status']=='PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY' and light95['exports']==lock['previous95_light_exports'],'wrong previous95 light qualification');core.need(core.ident((ROOT/'compatibility/linux-abi-values-linked-v11-light-source-lock.json').read_bytes())==lock['historical_v11_light_source_lock'],'wrong v11-light lock')
 tmp=dict(lock);tmp['repository_source_identities']={p:v for p,v in lock['repository_source_identities'].items() if p!='compatibility/linux-ustat-values-v1-source-lock.json'};union=core.original_verify(linux,tmp)
 for name,expected in lock['ustat_original_identities'].items():
  core.need(name not in union or union[name]==expected,'conflicting original');core.need(core.ident((linux/name).read_bytes())==expected,'wrong original source: '+name);union[name]=expected
 core.tool(compiler,lock['compiler_sha256']);core.tool(qemu,lock['qemu_sha256']);providers=[core.provider(build/label,compiler,lock) for label in ('cold_a','cold_b')];core.same_provider(*providers)
 for provider in providers:
  for n in lock['two_argument_readonly_exports']:provider['functions'][n].argtypes=[C.c_void_p,C.c_size_t]
 rebuilt=[];rebuilt_light=[];rebuilt95=[]
 for label,provider in zip(('a','b'),providers):
  prev=build/('rebuilt_previous79_'+label+'.so');objs=[provider['objects'][n] for n in lock['previous_qualified_units']];core.need(all(core.ident(o.read_bytes())==prior['objects'][n] for n,o in zip(lock['previous_qualified_units'],objs)),'previous qualified object changed');core.link(objs,prev);core.check_roster(prev,lock['previous_qualified_exports']);core.need(core.ident(prev.read_bytes())==prior['provider'],'previous complete provider identity mismatch');rebuilt.append(prev)
  prevlight=build/('rebuilt_previous89_'+label+'.so');lightobjects=[provider['objects'][n] for n in lock['previous_light_units']];core.need(all(core.ident(o.read_bytes())==light['objects'][n] for n,o in zip(lock['previous_light_units'],lightobjects)),'previous light object identity changed');core.link(lightobjects,prevlight);core.check_roster(prevlight,lock['previous_light_exports']);core.need(core.ident(prevlight.read_bytes())==light['provider'],'previous 89 provider identity mismatch');rebuilt_light.append(prevlight)
  prev95=build/('rebuilt_previous95_'+label+'.so');objects95=[provider['objects'][n] for n in lock['previous95_light_units']];core.need(all(core.ident(o.read_bytes())==light95['objects'][n] for n,o in zip(lock['previous95_light_units'],objects95)),'previous 95 object identity changed');core.link(objects95,prev95);core.check_roster(prev95,lock['previous95_light_exports']);core.need(core.ident(prev95.read_bytes())==light95['provider'],'previous 95 provider identity mismatch');rebuilt95.append(prev95)
 core.need(rebuilt95[0].read_bytes()==rebuilt95[1].read_bytes(),'previous95 cold reconstruction mismatch')
 core.need(rebuilt_light[0].read_bytes()==rebuilt_light[1].read_bytes(),'previous light cold reconstruction mismatch')
 core.need(rebuilt[0].read_bytes()==rebuilt[1].read_bytes(),'previous complete reconstruction mismatch')
 for path in (ROOT/'tests',ROOT/'tools'):sys.path.insert(0,str(path))
 results={};newnames=('linux_mips64el_compat_statfs_values_v1','linux_kdev_codec_values_v1')
 for u in lock['units']:
  if u['name'] not in newnames:continue
  m=core.importlib.import_module(P.Path(u['test']).stem);original=m.native;last=sys.argv;used=[];old=json.loads((ROOT/u['receipt']).read_text());receipts=[]
  for idx,provider in enumerate(providers):
   def native(b,c,s,label):
    if label!='native':return original(b,c,s,label)
    core.need(s==(ROOT/u['source']).read_bytes() and P.Path(c)==compiler,'new suite source/tool mismatch');used.append(idx);return [provider['functions'][n] for n in u['exports']],provider['objects'][u['name']]
   m.native=native;out=build/u['name']/str(idx);out.mkdir(parents=True,exist_ok=True);sys.argv=[u['test'],'--linux-root',str(linux),'--compiler',str(compiler),'--build',str(out)]
   keys=('qemu-i386',) if u['qemu'] else ('mips-root','mips-lib','qemu-mips64el')
   for name in keys:sys.argv+=['--'+name,str(getattr(a,name.replace('-','_')))]
   try:
    with contextlib.redirect_stdout(io.StringIO()):m.main()
   finally:sys.argv=last;m.native=original
   observed=json.loads((out/'receipt.json').read_text());core.need(observed==old,'new true original suite mismatch');receipts.append(core.ident((out/'receipt.json').read_bytes()))
  core.need(used==[0,1] and receipts[0]==receipts[1],'both complete providers not consumed');results[u['name']]={'receipt':receipts[0],'linked_provider_indices':used,'original_c_receipt_exact':True}
 core.need(set(results)==set(newnames),'new unit roster incomplete')
 neg={'wrong_compiler':core.expect_refusal(lambda:core.tool(qemu,lock['compiler_sha256']),'wrong tool identity')};objs=providers[0]['objects'];missing=build/'missing_kdev_codec.so';core.link([o for n,o in objs.items() if n!='linux_kdev_codec_values_v1'],missing);neg['missing_new_unit']=core.expect_refusal(lambda:core.check_roster(missing,lock['expected_exports']),'wrong provider export roster')
 bad=build/'same_symbol_mutant.o';src=(ROOT/'src/linux_termio_values_v1.hepta').read_bytes();pos=src.index(b'fn native_linux_termio_export_values_v1');mut=src[:pos]+src[pos:].replace(b'empty:u8 = const() {"value":0}',b'empty:u8 = const() {"value":1}',1);core.need(mut!=src,'no real mutant');core.compile_obj(compiler,mut,bad);wrong=build/'wrong_provider.so';core.link([bad if n=='linux_termio_values_v1' else o for n,o in objs.items()],wrong);core.check_roster(wrong,lock['expected_exports']);neg['same_roster_wrong_provider']=core.expect_refusal(lambda:core.need(core.ident(wrong.read_bytes())==core.ident(providers[0]['file'].read_bytes()),'wrong provider byte identity'),'wrong provider byte identity')
 badf=C.CDLL(str(wrong)).native_linux_termio_export_values_v1;badf.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p,C.c_size_t];badf.restype=C.c_uint64;from test_linux_termio_values_v1_native import invoke;core.need(invoke(badf,1,bytes(44))!=invoke(providers[0]['functions']['native_linux_termio_export_values_v1'],1,bytes(44)),'wrong provider behavior not distinguished')
 receipt={'status':'PASS_LIGHTWEIGHT_LINK_AND_NEW_SUITES_ONLY','full_108_export_historical_replay_status':'HOLD_NOT_RUN_RESOURCE_BOUND','historical_full_replayed_exports':79,'previous_79_provider_rebuilt_from_current_objects':prior['provider'],'previous_89_provider_rebuilt_from_current_objects':light['provider'],'previous_89_light_receipt':lock['historical_v10_light_receipt'],'previous_95_provider_rebuilt_from_current_objects':light95['provider'],'previous_95_light_receipt':lock['historical_v11_light_receipt'],'previous_full_receipt':lock['historical_v9_full_receipt'],'source_lock':core.ident(LOCK.read_bytes()),'source_branch_head':lock['source_branch_head'],'original_files':len(union),'repository_source_files':len(lock['repository_source_identities']),'exports':lock['expected_exports'],'objects':{k:core.ident(v.read_bytes()) for k,v in objs.items()},'provider':core.ident(providers[0]['file'].read_bytes()),'new_suites_only':results,'previous_24_suites_reexecuted':False,'negative_controls':neg,'default_dispatch_changed':False,'actual_api_syscalls_executed':False};(build/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps({'status':receipt['status'],'exports':len(receipt['exports']),'objects':len(objs),'provider':receipt['provider'],'new_suites':len(results),'full_replay':receipt['full_108_export_historical_replay_status']}))
if __name__=='__main__':main()
