#!/usr/bin/env python3
"""Pinned ordinary external math/scalar ABI final independent 312-entry replay."""
import argparse,hashlib,json,os,shutil,subprocess,sys,struct
from pathlib import Path
def ident(b):return dict(bytes=len(b),sha256=hashlib.sha256(b).hexdigest())
def blob(b):return hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
def exact(p,e):
 b=p.read_bytes();assert ident(b)=={k:e[k] for k in ('bytes','sha256')},p.name
 if 'git_blob' in e:assert blob(b)==e['git_blob'],p.name
 return b
def main():
 assert __debug__
 p=argparse.ArgumentParser(description=__doc__)
 for n in ('repo','math-pack','math-static','math-build','math-lock','original-math-catalog','original-closure','previous-v14','original-pack-proof','prepared','output'):p.add_argument('--'+n,type=Path,required=True)
 p.add_argument('--proof-combo');a=p.parse_args();ROOT=a.repo.resolve();pack=a.math_pack.resolve();stage=a.output.resolve();prep=a.prepared.resolve()
 sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
 import linux_ordinary_cross_dso_stack_v1_run as old
 from virtio_blk_legacy_support import elf
 import check_disk_init_boot_stack as stack
 lock=json.loads(a.math_lock.read_bytes());assert lock['scope']=='ordinary numeric ABI only' and lock['whole_linux_acceptance']=='HOLD' and not lock['production_changed']
 orig_catalog=json.loads(exact(a.original_math_catalog,lock['original_math_catalog']))['exports']
 new_catalog=json.loads(exact(pack/'catalog.json',lock['math_catalog']))['exports']
 static=json.loads(exact(a.math_static,lock['math_static']))
 assert len(orig_catalog)==len(new_catalog)==221 and set(orig_catalog)==set(new_catalog)==set(static['actual_exports'])
 for n,x in orig_catalog.items():
  assert all(new_catalog[n][k]==x[k] for k in ('hia_arguments','hia_result','effects','c_declaration')),n
 math={n:exact(pack/f,lock['math_libraries'][n]) for n,f in [('forward','ordinary_math_v15.so'),('reverse','reverse.so')]}
 assert static['library_sha256']==ident(math['forward'])['sha256']
 bounds={n:3*(int(q['conservative_call_stack_bytes'])+8)+4096 for n,q in static['actual_exports'].items()}
 held={n:b for n,b in bounds.items() if b>16384}
 if held:raise SystemExit('HOLD_MATH_CONSERVATIVE '+json.dumps(held,sort_keys=True))
 prior=json.loads((ROOT/'docs/evidence/native-linux-ordinary-combined-scalar-alternate-v14-20261224.json').read_bytes())
 cross=json.loads((ROOT/'compatibility/native-linux-ordinary-cross-dso-convergence-v1-lock.json').read_bytes())
 orig_baseline=json.loads((a.original_pack_proof/'report.json').read_bytes())
 prior_lock=json.loads((ROOT/'compatibility/native-linux-ordinary-scalar-pack-entry-v1.json').read_bytes())['prior_receipt']
 assert json.loads(exact(ROOT/prior_lock['path'],prior_lock))['stack']==orig_baseline['stack']
 build=json.loads(exact(a.math_build,lock['math_build']))
 assert build['exports']==221 and build['library_sha256']==ident(math['forward'])['sha256'] and build['reverse_sha256']==ident(math['reverse'])['sha256'] and build['catalog_sha256']==lock['math_catalog']['sha256']
 closure=a.original_closure.resolve();cb=(closure/'receipt.json').read_bytes();pb=(closure/'paths.txt').read_bytes()
 assert blob(cb)=='61849f43657bfaab738e8995b6a48b46ba0611f7' and blob(pb)=='dc8846b97fc65dd3348f7cb8098e4d1a9e3046f8'
 cc=json.loads(cb);paths=pb.decode().splitlines()+['external/pr434/src/linux_bit_scan_v1.hepta'];assert len(paths)==92
 original=a.original_math_catalog.parent.resolve()
 repl={d['old_path']:d for d in build['replacements']};assert len(repl)==len(build['replacements']) and set(repl)<=set(paths)
 assert {ident(x.read_bytes())['sha256'] for x in pack.glob('*.o')}=={d['candidate_obj_sha256'] for d in build['replacements']}
 link_objects=[];reused=[]
 for i,n in enumerate(paths):
  op=original/'objects'/f'{i:02d}.o';oldsha=ident(op.read_bytes())['sha256'];assert oldsha==cc['sources'][n]['object_sha256']
  if n in repl:
   q=pack/f'{i:02d}.o';r=repl[n]
   assert oldsha==r['old_object_sha256'] and ident(q.read_bytes())['sha256']==r['candidate_obj_sha256']
  else:q=op;reused.append(oldsha)
  link_objects.append(q)
 assert len(reused)==build['old_exact_reuse'] and hashlib.sha256(json.dumps(reused).encode()).hexdigest()==build['old_object_sha_list_digest']
 shared=set()
 for rec in cross['exact_shared']:
  assert rec['math_source'] not in repl and ident(link_objects[paths.index(rec['math_source'])].read_bytes())==rec['object']
  for n in rec['exports']:
   assert new_catalog[n]['object_sha256']==rec['object']['sha256'] and new_catalog[n]['source_blob']==rec['source']['git_blob']
   assert orig_catalog[n]==new_catalog[n];shared.add(n)
 assert len(shared)==33 and len(cross['exact_shared'])==6
 if a.proof_combo:
  combo=a.proof_combo;exside=combo.split('-extension-')[0];mside=combo.split('-extension-')[1].split('-')[0]
  assert combo in prior['positive'] and exside in math and mside in math
  cross['math_library']=ident(math[mside]);r={'positive':{exside:{'extension':prior['positive'][combo]['extension']}}}
  q=old.proof_side(exside,stage/combo,cross,r,orig_baseline)
  print(json.dumps(q,sort_keys=True));return
 assert not stage.exists() and not stage.is_relative_to(ROOT);st=os.statvfs(stage.parent);assert st.f_bavail*st.f_frsize>5.3*(1<<30) and st.f_favail>70000
 prepared=json.loads((prep/'prepared.json').read_bytes());assert prepared['expected_distinct_exports']==312 and prepared['expected_calls_per_actual_guarded_consumer']==5282 and not prepared['actual_consumer_executed']
 for n,d in prepared['generated'].items():exact(prep/n,d)
 names=set(prepared['scalar_symbols'])|set(prepared['buffer_symbols']);assert len(names)==312 and set(prepared['buffer_symbols'])<=set(new_catalog) and set(new_catalog)<=names
 stage.mkdir();report={'status':'FAIL','whole_linux_acceptance':'HOLD','production_changed':False,'actual_kernel_caller_qualified':False,'math_pin':ident(a.math_lock.read_bytes()),'shared_exact_objects':6,'shared_exact_symbols':33,'math_all_221_local_bounds':{},'combos':{},'old_gate_unchanged':True}
 env={k:v for k,v in os.environ.items() if not k.startswith('LD_')};env.update(LC_ALL='C',PYTHONDONTWRITEBYTECODE='1')
 def run(args,where=ROOT,expected=0):
  z=subprocess.run(list(map(str,args)),cwd=where,env=env,capture_output=True,timeout=180)
  assert z.returncode==expected,(args[0],z.returncode,z.stderr[-300:]);return z.stdout
 try:
  report['independent_relink']={}
  for side,seq in (('forward',link_objects),('reverse',link_objects[::-1])):
   dest=stage/('relinked-'+side+'.so')
   run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',dest,*seq])
   assert dest.read_bytes()==math[side]
   report['independent_relink'][side]={'identity':ident(math[side]),'old_exact_reuse':len(reused),'replacements':len(repl),'byte_identical':True}
  enc=dict(old.ENC);enc.update({'setg':(bytes.fromhex('0f9fc0'),'al'),'sar':(bytes.fromhex('48d3f8'),'rax,cl'),'movsx':(bytes.fromhex('480fbfc0'),'rax,ax')});stack.ORDINARY|=set(enc)
  for side,b in math.items():
   e=elf(b);t=e['sections']['.text'];ins=stack.decode(t['data'],t['address'],shutil.which('objdump'));results={}
   for n in sorted(new_catalog):
    si={n:e['symbols'][n]['value']};an=stack.Analyzer(ins,[(t['address'],t['address']+t['size'])],si,-1,16384);q=an.function(si[n]);raw=q['bytes'];bound=3*(raw+8)+4096
    assert q['return_sites']>0 and bound<=16384 and not any(ins[i].operation in old.FORBIDDEN for i in an.decoded_reachable)
    assert all((ins[i].raw,ins[i].operands)==enc[ins[i].operation] for i in an.decoded_reachable if ins[i].operation in enc),n
    results[n]={'raw':raw,'conservative':bound}
   report['math_all_221_local_bounds'][side]={'library':ident(b),'rows':results,'count':len(results),'maximum':max(q['conservative'] for q in results.values())}
  assert report['math_all_221_local_bounds']['forward']['rows']==report['math_all_221_local_bounds']['reverse']['rows']
  for combo,oldrec in prior['positive'].items():
   exside=combo.split('-extension-')[0];mside=combo.split('-extension-')[1].split('-')[0];d=stage/combo;d.mkdir()
   ext=exact(a.previous_v14/combo/'ordinary_scalar_extension_v1.so',oldrec['extension']);(d/'ordinary_scalar_extension_v1.so').write_bytes(ext);(d/'ordinary_math_v15.so').write_bytes(math[mside])
   # Isolate each actual eager DSO binding proof process, no loader reuse across arms.
   proof=json.loads(run([sys.executable,'-B',str(Path(__file__).resolve()),'--repo',ROOT,'--math-pack',pack,'--math-static',a.math_static,'--math-build',a.math_build,'--math-lock',a.math_lock,'--original-math-catalog',a.original_math_catalog,'--original-closure',a.original_closure,'--previous-v14',a.previous_v14,'--original-pack-proof',a.original_pack_proof,'--prepared',prep,'--output',stage,'--proof-combo',combo]))
   assert proof['exact_original_124_stack_bounds_equal'] and proof['external_sites_count']==22
   exe=d/'consumer';run(['gcc','-std=gnu11','-O2','-Wall','-Wextra','-Werror','-pthread','-fPIE','-pie','-ffile-prefix-map='+str(prep)+'=heptakernel-generated','-I',prep,prep/'consumer.c','-L.','-Wl,--no-as-needed','-Wl,-z,now','-Wl,-z,relro','-Wl,-rpath,$ORIGIN','-l:ordinary_scalar_extension_v1.so','-l:ordinary_math_v15.so','-o',exe],where=d)
   sy=run(['readelf','-W','--dyn-syms',exe]);und={f[-1] for line in sy.decode().splitlines() if len(f:=line.split())>=8 and f[-1].startswith('native_linux_') and f[-2]=='UND'};assert und==names
   rel=run(['readelf','-Wr',exe]);assert sum('R_X86_64_JUMP_SLOT' in line and 'native_linux_' in line for line in rel.decode().splitlines())==312
   result=json.loads(run(['sh','-c','ulimit -c 0; exec "$@"','guard',exe,prep/'admitted-corpus.bin'],where=d))
   assert result==dict(status='PASS',mismatches=0,actual_native_calls=5282,distinct_native_exports_called=312,actual_stack_bytes=16384,caller_reserve_bytes_verified=4096,actual_guard_faults=2,read_only_corpus=True,math_provider_loaded=1,extension_loaded=1,old_full_pack_loaded=0)
   report['combos'][combo]={'static_original_124':proof,'consumer':ident(exe.read_bytes()),'actual_dynamic_symbols':len(und),'actual_jump_slots':312,'observed':result}
  assert len({x['consumer']['sha256'] for x in report['combos'].values()})==1
  first=next(iter(report['combos']));d=stage/first
  corpus=(prep/'admitted-corpus.bin').read_bytes()
  for name,offset,value in [('bad-last-index',len(corpus)-72,290),('bad-last-arity',len(corpus)-64,99)]:
   data=bytearray(corpus);struct.pack_into('<Q',data,offset,value);f=stage/(name+'.bin');f.write_bytes(data)
   z=json.loads(run([d/'consumer',f],where=d,expected=2));assert z=={'status':'REFUSED_CORPUS','actual_native_calls':0}
   report[name]=z
  report.update(status='PASS_ALL_312_ORDINARY_NUMERIC_EXTERNAL_C_ABI_16K',actual_distinct_ordinary_exports=312,actual_native_calls=4*5282,whole_math_221_conservative_pass=True,all_old_124_cross_dso_reproved=True)
 finally:(stage/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(report['status'],report['actual_native_calls'])
if __name__=='__main__':main()
