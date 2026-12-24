#!/usr/bin/env python3
"""Six exact original ordinary C value corpora and one selected 75-export guarded graph."""
import argparse,contextlib,ctypes as C,hashlib,importlib.util,json,os,pathlib as P,re,subprocess as S,sys,tempfile
p=argparse.ArgumentParser()
for k in ('lib-root','old-graph-build','old-stack-root','errname-root','errname-build','cp874-root','cp874-build','iso-root','iso-build','cp1255-root','cp1255-build','compiler','build'):p.add_argument('--'+k,required=True,type=P.Path)
a=p.parse_args();root=P.Path(__file__).resolve().parents[1];lock=json.loads((root/'compatibility/native-linux-nls-compact-packed-values-v2-lock.json').read_text())
def sha(b):return hashlib.sha256(b).hexdigest()
def ident(b):return dict(bytes=len(b),sha256=sha(b),git_blob_sha1=hashlib.sha1(f'blob {len(b)}\0'.encode()+b).hexdigest())
def check(p,r):
 b=p.read_bytes();assert all(r[k]==v for k,v in ident(b).items()),p;return b
def resource():
 x=os.statvfs(a.old_graph_build);assert x.f_bavail*x.f_frsize>=int(5.3*(1<<30)) and x.f_favail>=70000;return dict(available_bytes=x.f_bavail*x.f_frsize,available_inodes=x.f_favail)
start=resource();b=a.build.resolve();b.mkdir(parents=True,exist_ok=True);assert not any(b.iterdir())
libroot=a.lib_root.resolve();comp=a.compiler.resolve();assert sha(comp.read_bytes())==lock['compiler_sha256']
for r in lock['test_files']:check(libroot/r['path'],r)
check(libroot/lock['header']['path'],lock['header']);gen=root/lock['generator']['path'];check(gen,lock['generator'])
sys.path.insert(0,str(libroot/'tests'));import linux_nls_singlebyte_native_v1 as e
def run(*args,**kw):return S.check_output([str(x) for x in args],**kw)
def compile_hia(raw,path):
 obj=run(comp,input=raw,env={'PATH':''});path.write_bytes(obj);return ident(obj)
def link(objs,path):
 run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',path,*objs)
 assert not run('nm','-u',path).strip() and b'There are no relocations' in run('readelf','-Wr',path) and b'NEEDED' not in run('readelf','-Wd',path)
 return ident(path.read_bytes())
def symbols(raw):return set(re.search(rb'^exports\((.*?)\)',raw,re.M).group(1).decode().split(','))
def rel(o):return re.findall(rb'R_X86_64_PLT32\s+[^\n]*?(native_linux_\w+)',run('readelf','-Wr',o))
anc=a.old_graph_build.resolve();prraw=check(libroot/lock['regular_source']['path'],lock['regular_source']);prpin=next(r for r in lock['old_objects'] if r['module']=='linux_unaligned_fixed_v1')
provider=anc/'cold0/linux_unaligned_fixed_v1.o';assert sha(provider.read_bytes())==prpin['object_sha256'] and (anc/'cold1/linux_unaligned_fixed_v1.o').read_bytes()==provider.read_bytes()
selected={};prev_entries={};sources={};objects={};records={};allfn=0;allnames=set()
def record_source(name,raw): 
 global allfn
 assert name not in sources;names=symbols(raw);assert not allnames&names;allnames.update(names);allfn+=len(re.findall(rb'^fn ',raw,re.M));sources[name]=ident(raw)
record_source('linux_unaligned_fixed_v1',prraw);objects['linux_unaligned_fixed_v1']=provider
for tag,rr,bb in [('errname',a.errname_root,a.errname_build),('cp874',a.cp874_root,a.cp874_build),('iso8859_6',a.iso_root,a.iso_build),('cp1255',a.cp1255_root,a.cp1255_build)]:
 rr=rr.resolve();bb=bb.resolve();sp=lock['selected'][tag];raw=check(rr/sp['source']['path'],sp['source']);rf=rr/sp['receipt']['path'];rec=json.loads(check(rf,sp['receipt']));term=rec['terminal_summary'];obj=bb/'new0.o';assert ident(obj.read_bytes())==sp['object'] and (bb/'new1.o').read_bytes()==obj.read_bytes()
 n='linux_errname_v1' if tag=='errname' else f'linux_nls_{tag}_values_v1';record_source(n,raw);objects[n]=obj;selected[tag]=dict(source=ident(raw),object=sp['object'],previous_images=[])
 for r in term['results']:
  order=r['order'];assert sha((bb/(order+'.so')).read_bytes())==r['elf']['sha256'];selected[tag]['previous_images'].append(dict(order=order,elf=r['elf']))
  if tag=='errname':
   prev_entries[order]=json.loads(check(rf.parent/r['other_entries_shard'],rec['shards'][r['other_entries_shard']]));prev_entries[order]['native_linux_errname_v1']=r['errname_entry']
  else:prev_entries[order].update(r['current_'+tag])
assert all(len(v)==75 for v in prev_entries.values())
print('selected four immutable alternatives reconstructed',file=sys.stderr,flush=True)
for tag,pr in lock['profiles'].items():
 resource();d=b/tag;d.mkdir()
 for k in ('original_reference','original_lock'):check(libroot/pr[k]['path'],pr[k])
 oldraw=check(libroot/pr['old_source']['path'],pr['old_source']);newraw=check(root/pr['new_source']['path'],pr['new_source']);oldreport=json.loads(check(libroot/pr['old_report']['path'],pr['old_report']))
 args=[sys.executable,str(gen),'--profile',tag,'--old',str(libroot/pr['old_source']['path'])]
 for k,v in pr['parameters'].items():args+=['--'+k.replace('_','-'),str(v)]
 assert run(*args)==newraw
 old=d/'old.o';new0=d/'new0.o';new1=d/'new1.o';oi=compile_hia(oldraw,old);ni=compile_hia(newraw,new0);assert compile_hia(newraw,new1)==ni and oi['sha256']==oldreport['graph']['modules'][0]['object_sha256']
 assert symbols(oldraw)==symbols(newraw) and rel(old)==rel(new0)==[b'native_linux_put_unaligned_le16_v1']
 for o in (old,new0):run('objcopy','--dump-section','.hia.abi='+str(d/(o.stem+'.abi')),o,d/(o.stem+'-copy.o'))
 abi=(d/'old.abi').read_bytes();assert abi==(d/'new0.abi').read_bytes()
 # Alter only the actual private A-Z numeric ASCII offset; both direct lower and the existing comparison caller must detect it.
 lo=newraw.index(b'fn ascii_lower(');hi=newraw.index(b'\nend\n',lo);sec=newraw[lo:hi];token=b'ascii_change:u64 = const() {"value":32}';assert sec.count(token)==1
 mut=newraw[:lo]+sec.replace(token,b'ascii_change:u64 = const() {"value":33}')+newraw[hi:]
 mutant=d/'wrong.o';mi=compile_hia(mut,mutant);assert mi!=ni
 # The exact frozen original runner still proves old generator==old source, and now uses only the true new HIA provider.
 e.PROFILES={tag:(P.Path(pr['original_reference']['path']).name,pr['original_reference']['sha256'],pr['original_reference']['git_blob_sha1'],pr['pages'])}
 def hbuild(comp0,tmp,source,wrong=False):
  assert comp0==comp and source==oldraw
  rows=[dict(module=f'linux_nls_{tag}_values_v1',source=newraw,source_sha256=sha(newraw),object_sha256=ni['sha256']),dict(module='linux_unaligned_fixed_v1',source=prraw,source_sha256=sha(prraw),object_sha256=prpin['object_sha256'])]
  f,r=e.build_graph(comp,rows,tmp,26,1,{rows[0]['module']:mut} if wrong else None)
  return {op:f[f'native_linux_nls_{tag}_{op}_v1'] for op in e.OPS},r
 e.hbuild=hbuild
 origarg=sys.argv[:];sys.argv=['exact-original-runner','--profile',tag,'--compiler',str(comp),'--report',str(d/'original-corpus.json')];tempfile.tempdir=str(d)
 try:
  with contextlib.redirect_stdout(sys.stderr):e.main()
 finally:sys.argv=origarg
 r=json.loads((d/'original-corpus.json').read_bytes())
 for k in ('profile','linux_revision','original_source_sha256','original_git_blob','original_table_sha256','original_reverse_pages','valid_rows_by_profile','original_c_comparisons','original_noaccess_rows','original_zero_case_table_fallback_rows','original_nonroundtrip_forward_byte_count','original_zero_char_written_before_EINVAL','adapter_refusals','result_stream_sha256','original_tu_sha256','original_builds'):
  assert r[k]==oldreport[k],(tag,k)
 assert r['graph']['modules'][0]['object_sha256']==ni['sha256'] and r['graph']['modules'][1]['object_sha256']==prpin['object_sha256']
 r['historical_generation_source_sha256']=r.pop('source_sha256');r['actual_compact_source_sha256']=sha(newraw);r['compiled_mutant_source_sha256']=sha(mut)
 # Exact signed32 narrowing extra rows: compare old and new native outputs against an independent supplied-byte model.
 # Original positive-count accessible-domain comparisons already exhaustive in frozen corpus; malformed views use the existing adapter contract.
 oldso=d/'old.so';newso=d/'new.so';link([old,provider],oldso);link([new0,provider],newso)
 handles=[C.CDLL(str(x)) for x in (oldso,newso)];fns=[]
 for h in handles:
  f=getattr(h,f'native_linux_nls_{tag}_strnicmp_v1');f.argtypes=[C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64,C.c_uint64];f.restype=C.c_uint64;fns.append(f)
 rawc=e.locked(e.BASE/P.Path(pr['original_reference']['path']).name,pr['original_reference']['sha256'],pr['original_reference']['git_blob_sha1']);table,_=e.read_tables(rawc);lower=lambda x:table['charset2lower'][x] or x
 extra=[];MASK=(1<<64)-1;INVALID=1<<63
 for rawc in (0,1,2,3,0x7fffffff,0x80000000,0xffffffff,0x100000000,0x100000001,0x100000002,0x180000000,0xffffffffffffffff):
  for aa,bb in [(b'',b''),(b'A',b'a'),(b'A',b'z'),(b'A\0',b'a\0'),(b'\x80',b'\x81'),(b'A',b'a\0')]:
   n=C.c_int(rawc&0xffffffff).value
   want=0
   if n<0:want=INVALID
   elif n:
    for i in range(n):
     if i>=len(aa) or i>=len(bb):want=INVALID;break
     if lower(aa[i])!=lower(bb[i]):want=1;break
   ga=e.Guard(aa,True);gb=e.Guard(bb,True)
   try:
    ap=ga.base if not aa or n<=0 else ga.pointer;bp=gb.base if not bb or n<=0 else gb.pointer
    got=[f(ap,len(aa),bp,len(bb),rawc&MASK) for f in fns];assert got==[want,want],(tag,rawc,aa,bb,got,want)
   finally:ga.close();gb.close()
   extra.append(dict(raw_count=rawc,a=aa.hex(),b=bb.hex(),expected=want,actual_old_new=got))
 n=f'linux_nls_{tag}_values_v1';record_source(n,newraw);objects[n]=new0;records[tag]=dict(old_object=oi,new_object=ni,same_abi=ident(abi),typed_import='native_linux_put_unaligned_le16_v1',mutation_object=mi,actual_original_corpus=r,extra_signed32_adapter_rows=extra)
 (d/'profile-receipt.json').write_text(json.dumps(records[tag],indent=2,sort_keys=True)+'\n')
 print(tag,'verified',ni['sha256'],'original C',r['original_c_comparisons'],'extra',len(extra),file=sys.stderr,flush=True)
resource();assert len(allnames)==75 and len(objects)==11 and len(records)==6
anfile=libroot/'tests/linux_priority_arrays_stack_v1.py';sp=importlib.util.spec_from_file_location('strict_original_ordinary_analyzer',anfile);an=importlib.util.module_from_spec(sp);sp.loader.exec_module(an);an.NAMES=allnames
host=a.old_stack_root.resolve()/lock['original_consumer']['path'];check(host,lock['original_consumer']);results=[]
changed={n for n in allnames if any(f'_{tag}_' in n for tag in records)};assert len(changed)==36
for order in ('forward','reverse'):
 objs=[objects[x['module']] for x in lock['old_objects']]
 if order=='reverse':
  objs=[p.parent/'new1.o' if p.name=='new0.o' else p for p in reversed(objs)]
 lib=b/(order+'.so');li=link(objs,lib);dyn=run('nm','-D','--defined-only',lib).decode();assert {l.split()[2] for l in dyn.splitlines() if len(l.split())==3 and l.split()[1]=='T'}==allnames
 st=an.analyze(lib,allfn);assert st['engineering_pass']==75 and st['engineering_hold']==0
 for n in allnames-changed:
  for k in ('native_SP_excursion_bound','max_byte_path_depth','old_engineering_formula_bytes','old_16KiB_engineering_bound_pass'):assert prev_entries[order][n][k]==st['entries'][n][k],(n,k)
 duplicate=[]
 for tag in records:
  old=b/tag/'old.o';q=S.run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',str(b/'refused.so'),*[str(x) for x in objs],str(old)],capture_output=True);assert q.returncode!=0 and b'multiple definition' in q.stderr and f'native_linux_nls_{tag}_'.encode() in q.stderr;duplicate.append(dict(profile=tag,returncode=q.returncode))
 exe=b/('consumer-'+order);run('cc','-std=gnu11','-O2','-pthread',host,'-L'+str(lib.parent),'-Wl,--no-undefined','-l:'+lib.name,'-o',exe);nd=run('nm','-D',exe)
 assert all(re.search(rb'\bU '+n.encode()+rb'$',nd,re.M) for n in allnames)
 obs=[]
 for mode in ('lazy','pre_resolved'):
  env=dict(os.environ,LD_LIBRARY_PATH=str(lib.parent));env.pop('LD_BIND_NOW',None)
  if mode=='pre_resolved':env['LD_BIND_NOW']='1'
  q=S.run([str(exe)],env=env,capture_output=True,timeout=30);assert q.returncode==0,(order,mode,q.returncode,q.stderr)
  ob=json.loads(q.stdout);assert ob==dict(status='PASS',stack_bytes=16384,caller_reserve_bytes=4096,actual_calls=75,guard_faults=2);obs.append(dict(mode=mode,**ob))
 results.append(dict(order=order,elf=li,strict_summary={k:v for k,v in st.items() if k!='entries'},entries=st['entries'],previous_entries={n:prev_entries[order][n] for n in sorted(changed)},other39_bounds_unchanged=True,ordinary_guard=obs,consumer_sha256=sha(exe.read_bytes()),mutually_exclusive_link_rejections=duplicate))
 resource()
print(json.dumps(dict(status='QUALIFIED_SIX_ORDINARY_FIXED_MAPPING_ALTERNATIVES_AND_FULL_INDEPENDENT_STRICT_STACK',scope=lock['scope'],profiles=records,selected_four=selected,regular_provider=prpin,sources=sources,results=results,ordinary_objects=11,ordinary_unique_exports=75,strict_pass_per_order=75,strict_hold_per_order=0,previous_strict_pass=45,previous_strict_hold=30,original_c_comparisons=sum(r['actual_original_corpus']['original_c_comparisons'] for r in records.values()),new_original_corpus_rows=sum(sum(r['actual_original_corpus']['valid_rows_by_profile'].values()) for r in records.values()),extra_signed32_adapter_rows=sum(len(r['extra_signed32_adapter_rows']) for r in records.values()),old_graph_original_failures_preserved=True,old_frozen_180_103_316_635_unchanged=True,actual_kernel_replacements=0,whole_linux='HOLD',resource_before=start,resource_after=resource()),indent=2,sort_keys=True))
