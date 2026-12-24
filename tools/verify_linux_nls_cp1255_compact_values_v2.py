#!/usr/bin/env python3
"""Original fixed cp1255 ordinary value corpus + exact selected independent guarded graph."""
import argparse,contextlib,hashlib,importlib.util,json,os,pathlib as P,re,struct,subprocess as S,sys,tempfile
p=argparse.ArgumentParser()
for k in ('lib-root','old-graph-build','old-stack-root','errname-root','errname-build','cp874-root','cp874-build','iso-root','iso-build','compiler','build'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-nls-cp1255-compact-values-v2-lock.json').read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(p,r):
 b=p.read_bytes();assert all(r[k]==v for k,v in ident(b).items()),p;return b
def resource():
 x=os.statvfs(a.old_graph_build);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir());libroot=a.lib_root.resolve();comp=a.compiler.resolve();assert sha(comp.read_bytes())==lock['compiler_sha256']
for r in lock['test_files']:check(libroot/r['path'],r)
for k in ('original_reference','header','old_lock'):check(libroot/lock[k]['path'],lock[k])
oldraw=check(libroot/lock['old_source']['path'],lock['old_source']);newraw=check(root/lock['candidate']['path'],lock['candidate']);oldreport=json.loads(check(libroot/lock['old_report']['path'],lock['old_report']))
gen=root/lock['generator']['path'];check(gen,lock['generator']);assert S.check_output([sys.executable,str(gen),'--old',str(libroot/lock['old_source']['path']),'--leaf',str(lock['generator_leaf'])])==newraw
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
def compile_hia(raw,path):
 obj=run(comp,input=raw,env={'PATH':''});path.write_bytes(obj);return ident(obj)
def link(objs,path):
 run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs)
 assert not run('nm','-u',path).strip() and b'There are no relocations' in run('readelf','-Wr',path) and b'NEEDED' not in run('readelf','-Wd',path)
 return ident(path.read_bytes())
new0=b/'new0.o';new1=b/'new1.o';ni=compile_hia(newraw,new0);assert compile_hia(newraw,new1)==ni
old=b/'old.o';oi=compile_hia(oldraw,old);assert oi['sha256']==oldreport['graph']['modules'][0]['object_sha256']
for o in (old,new0):
 run('objcopy','--dump-section','.hia.abi='+str(b/(o.stem+'.abi')),o,b/(o.stem+'-copy.o'))
abi=(b/'old.abi').read_bytes();assert abi==(b/'new0.abi').read_bytes();rel=lambda o:re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',o))
assert rel(old)==rel(new0)==[b'native_linux_put_unaligned_le16_v1']
# Exact existing original test body. Only its hbuild provider is replaced; original source generation/assert stays old.
sys.path.insert(0,str(libroot/'tests'));import linux_nls_singlebyte_native_v1 as e
e.PROFILES={'cp1255':('nls_cp1255.c',lock['original_reference']['sha256'],lock['original_reference']['git_blob_sha1'],6)}
provider=libroot/'src/linux_unaligned_fixed_v1.hepta';prraw=provider.read_bytes();prpin=next(r for r in lock['old_objects'] if r['module']=='linux_unaligned_fixed_v1')
startfn=newraw.index(b'fn lower(');endfn=newraw.index(b'\nend\n',startfn);s=newraw[startfn:endfn];token=b'r0_start:u64 = const() {"value":97}';assert s.count(token)==1
mut=newraw[:startfn]+s.replace(token,b'r0_start:u64 = const() {"value":96}')+newraw[endfn:]
bad=b/'bad.o';bi=compile_hia(mut,bad);assert bi!=ni
# Compile/verify exactly the two-object ordinary graph with original builder and original true missing-provider test.
def hbuild(comp0,d,source,wrong=False):
 assert comp0==comp and source==oldraw
 rows=[dict(module='linux_nls_cp1255_values_v1',source=newraw,source_sha256=sha(newraw),object_sha256=ni['sha256']),dict(module='linux_unaligned_fixed_v1',source=prraw,source_sha256=sha(prraw),object_sha256=prpin['object_sha256'])]
 f,r=e.build_graph(comp,rows,d,26,1,{rows[0]['module']:mut} if wrong else None)
 return {op:f['native_linux_nls_cp1255_'+op+'_v1'] for op in e.OPS},r
e.hbuild=hbuild
origarg=sys.argv[:];sys.argv=['exact-original-runner','--profile','cp1255','--compiler',str(comp),'--report',str(b/'original-corpus.json')]
# original main creates only bounded temporary ordinary test files and caller-owned synthetic buffers.
tempfile.tempdir=str(b)
try:
 with contextlib.redirect_stdout(sys.stderr):e.main()
finally:sys.argv=origarg
r=json.loads((b/'original-corpus.json').read_bytes())
for k in ('profile','linux_revision','original_source_sha256','original_git_blob','original_table_sha256','original_reverse_pages','valid_rows_by_profile','original_c_comparisons','original_noaccess_rows','original_zero_case_table_fallback_rows','original_nonroundtrip_forward_byte_count','original_zero_char_written_before_EINVAL','adapter_refusals','result_stream_sha256','original_tu_sha256','original_builds'):
 assert r[k]==oldreport[k],k
assert r['graph']['modules'][0]['object_sha256']==ni['sha256'] and r['graph']['modules'][1]['object_sha256']==prpin['object_sha256']
# The original runner's source field refers to its frozen old source-generation check, not the new actual object.
r['historical_generation_source_sha256']=r.pop('source_sha256');r['actual_compact_source_sha256']=sha(newraw);r['compiled_mutant_source_sha256']=sha(mut)
resource()
anc=a.old_graph_build.resolve();eb=a.errname_build.resolve();eroot=a.errname_root.resolve();eraw=check(eroot/lock['selected_errname']['path'],lock['selected_errname']);erec_file=eroot/lock['selected_errname_receipt']['path'];erec=json.loads(check(erec_file,lock['selected_errname_receipt']))
prev=erec['terminal_summary'];assert prev['new_engineering_pass_per_order']==31 and prev['new_engineering_hold_per_order']==44
cr=a.cp874_root.resolve();cb=a.cp874_build.resolve();craw=check(cr/lock['selected_cp874']['path'],lock['selected_cp874']);cprior=json.loads(check(cr/lock['selected_cp874_receipt']['path'],lock['selected_cp874_receipt']))['terminal_summary'];assert cprior['strict_pass_per_order']==36 and cprior['strict_hold_per_order']==39
co=cb/'new0.o';assert ident(co.read_bytes())==lock['selected_cp874_object'] and (cb/'new1.o').read_bytes()==co.read_bytes()
ir=a.iso_root.resolve();ib=a.iso_build.resolve();iraw=check(ir/lock['selected_iso']['path'],lock['selected_iso']);iprior=json.loads(check(ir/lock['selected_iso_receipt']['path'],lock['selected_iso_receipt']))['terminal_summary'];assert iprior['strict_pass_per_order']==41 and iprior['strict_hold_per_order']==34
io=ib/'new0.o';assert ident(io.read_bytes())==lock['selected_iso_object'] and (ib/'new1.o').read_bytes()==io.read_bytes()
en=(eb/'new0.o');assert ident(en.read_bytes())==lock['selected_errname_object'] and (eb/'new1.o').read_bytes()==en.read_bytes()
anfile=libroot/'tests/linux_priority_arrays_stack_v1.py';sp=importlib.util.spec_from_file_location('exact_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an)
allnames=set();allfn=0
for raw in (newraw,eraw,craw,iraw,*[check(libroot/u['path'],u) for u in lock['sources']]):
 allnames.update(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','));allfn+=len(re.findall(rb'^fn ',raw,re.M))
assert len(allnames)==75;an.NAMES=allnames
host=a.old_stack_root.resolve()/lock['original_consumer']['path'];check(host,lock['original_consumer'])
results=[];other=[];my_names={n for n in allnames if 'cp1255' in n};assert len(my_names)==6
for entry in lock['old_objects']:
 n=entry['module']
 if n in ('linux_errname_v1','linux_nls_cp1255_values_v1','linux_nls_cp874_values_v1','linux_nls_iso8859_6_values_v1'):continue
 o=anc/'cold0'/(n+'.o');assert sha(o.read_bytes())==entry['object_sha256'] and (anc/'cold1'/(n+'.o')).read_bytes()==o.read_bytes();other.append(dict(module=n,sha256=entry['object_sha256']))
for order,newobj in [('forward',new0),('reverse',new1)]:
 prior=next(x for x in prev['results'] if x['order']==order);assert sha((eb/(order+'.so')).read_bytes())==prior['elf']['sha256']
 orig_entries=json.loads(check(erec_file.parent/prior['other_entries_shard'],erec['shards'][prior['other_entries_shard']]))
 orig_entries['native_linux_errname_v1']=prior['errname_entry']
 cp_prev=next(x for x in cprior['results'] if x['order']==order);assert sha((cb/(order+'.so')).read_bytes())==cp_prev['elf']['sha256'];orig_entries.update(cp_prev['current_cp874'])
 iso_prev=next(x for x in iprior['results'] if x['order']==order);assert sha((ib/(order+'.so')).read_bytes())==iso_prev['elf']['sha256'];orig_entries.update(iso_prev['current_iso8859_6'])
 objs=[newobj if x['module']=='linux_nls_cp1255_values_v1' else en if x['module']=='linux_errname_v1' else co if x['module']=='linux_nls_cp874_values_v1' else io if x['module']=='linux_nls_iso8859_6_values_v1' else anc/'cold0'/(x['module']+'.o') for x in lock['old_objects']]
 if order=='reverse':objs.reverse()
 lib=b/(order+'.so');li=link(objs,lib)
 duplicate=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'refused.so'),*[str(x) for x in objs],str(old)],capture_output=True)
 assert duplicate.returncode!=0 and b'multiple definition' in duplicate.stderr and b'native_linux_nls_cp1255_' in duplicate.stderr
 st=an.analyze(lib,allfn);assert st['engineering_pass']==45 and st['engineering_hold']==30
 for n,entry in st['entries'].items():
  if n in my_names:assert entry['old_16KiB_engineering_bound_pass']
  else:
   for k in ('native_SP_excursion_bound','max_byte_path_depth','old_engineering_formula_bytes','old_16KiB_engineering_bound_pass'):assert orig_entries[n][k]==entry[k],(n,k)
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(lib.parent),'-Wl,--no-undefined','-l:'+lib.name,'-o',exe)
 dyn=run('nm','-D',exe);assert all(re.search(rb'\bU '+n.encode()+rb'$',dyn,re.M) for n in allnames)
 obs=[]
 for mode in ('lazy','pre_resolved'):
  env=dict(os.environ,LD_LIBRARY_PATH=str(lib.parent));env.pop('LD_BIND_NOW',None)
  if mode=='pre_resolved':env['LD_BIND_NOW']='1'
  proc=S.run([str(exe)],env=env,capture_output=True,timeout=30);assert proc.returncode==0,(order,mode,proc.returncode,proc.stderr)
  ob=json.loads(proc.stdout);assert ob==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=75,guard_faults=2);obs.append(dict(mode=mode,**ob))
 results.append(dict(order=order,elf=li,strict_summary={k:v for k,v in st.items() if k!='entries'},current_cp1255={n:st['entries'][n] for n in sorted(my_names)},prior_cp1255={n:orig_entries[n] for n in sorted(my_names)},other_69_unchanged=True,ordinary_guard=obs,consumer_sha256=sha(exe.read_bytes()),duplicate_mutually_exclusive_refused=duplicate.returncode))
 resource()
print(json.dumps(dict(status='QUALIFIED_ORDINARY_FIXED_CP1255_ALTERNATIVE_ONLY',scope=lock['scope'],old_object=oi,new_object=ni,abi_same=ident(abi),single_typed_import='native_linux_put_unaligned_le16_v1',mutation_object=bi,actual_original_corpus=r,other_seven_original_objects=other,selected_iso_object=lock['selected_iso_object'],selected_cp874_object=lock['selected_cp874_object'],selected_errname_object=lock['selected_errname_object'],results=results,prior_original_11_full_guard_failure_preserved=True,prior_compact_errname_full_guard_preserved=True,strict_pass_per_order=45,strict_hold_per_order=30,old_frozen_180_103_316_635_unchanged=True,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
