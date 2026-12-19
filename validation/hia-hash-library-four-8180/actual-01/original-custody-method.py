import base64,gzip,hashlib,io,json,pathlib,stat,tarfile
p=pathlib.Path('/workspace/scratch/8180d1087e74/source-review-02/hash-all-four-01')
out=p.parent/'hash-all-four-custody-01'
def require(ok,label):
 if not ok:raise RuntimeError(label)
def ident(b):
 return {'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'git_blob':hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()}
def exact(raw,expected,label):
 got=ident(raw); require(all(got[k]==expected[k] for k in ['bytes','sha256']),label)
 if 'git_blob' in expected:require(got['git_blob']==expected['git_blob'],label+' Git')
 return got
prep=json.loads((p/'preparation.json').read_bytes())
manifest=json.loads((p/'source-tree/compatibility/hia-hash-library-components.json').read_bytes())
report=json.loads((p/'build-output/report.json').read_bytes())
execution=json.loads((p/'original-execution.json').read_bytes())
require(execution['build']['terminal']['exit_code']==0 and execution['build']['terminal']['chunk_id']=='3eba1e','original build terminal')
require(report['status']=='PASS' and report['all_original_inputs_unchanged'] and report['all_retained_outputs_unchanged'],'complete original build PASS')
require(report['compiler_attempts']==report['compiler_calls']==report['compiler_processes_completed']==report['planned_compiler_calls']==8,'eight original compilers')
names=prep['expected_resolved'];require(report['resolved_components']==names and report['requested_components']==prep['expected_requested'],'four ordered components')
require(len(report['components'])==4 and len(report['commands'])==8,'complete original rows')
require(report['GCC_calls']==report['native_entries']==report['guest_entries']==0,'no additional runtime calls')
for row in prep['inputs']:exact((p/row['path']).read_bytes(),row,row['path'])
compiler=(p/'compiler-input').read_bytes();exact(compiler,prep['compiler_input'],'original compiler')
require((p/'build-output/compiler').read_bytes()==compiler,'staged compiler identical')
require((p/'build-output/manifest.json').read_bytes()==(p/'source-tree/compatibility/hia-hash-library-components.json').read_bytes(),'retained manifest')
totals={'object_bytes':0,'text_bytes':0,'metadata_bytes':0,'exports':0,'imports':0,'relocations':0}
available={m['id']:m for m in manifest['components']}
for idx,c in enumerate(report['components']):
 name=c['id'];m=available[name];require(name==names[idx] and c['status']=='PASS','component order/pass')
 src=(p/'source-tree'/m['source']['path']).read_bytes();exact(src,m['source'],'whole source')
 require((p/'build-output'/name/'source.hepta.in').read_bytes()==src,'retained source stdin')
 raw=(p/'build-output/objects'/(name+'.o')).read_bytes();exact(raw,m['expected_object'],'expected object')
 exact(raw,c['object'],'reported object')
 for number in [1,2]:
  command=report['commands'][2*idx+number-1];require(command['component']==name and command['label']=='compile-'+str(number),'command order')
  require(command['launched'] and command['exit_code']==0,'original compiler terminal')
  output=(p/'build-output'/name/('compile-'+str(number)+'.stdout')).read_bytes()
  err=(p/'build-output'/name/('compile-'+str(number)+'.stderr')).read_bytes()
  require(output==raw and err==b'','whole outputs and empty stderr')
  exact(output,command['stdout'],'reported stdout');exact(err,command['stderr'],'reported stderr')
  exact(src,command['stdin'],'original stdin')
 canonical=c['canonical']
 require(all(canonical[k] for k in ['complete_canonical_layout_checked','complete_metadata_checked','complete_relocations_checked']),'original canonical checks')
 for name2 in ['text','metadata']:require(all(canonical[name2][k]==m['expected_'+name2][k] for k in ['bytes','sha256']),'expected '+name2)
 totals['object_bytes']+=len(raw);totals['text_bytes']+=canonical['text']['bytes'];totals['metadata_bytes']+=canonical['metadata']['bytes']
 totals['exports']+=len(m['exports']);totals['imports']+=len(m.get('imports',[]));totals['relocations']+=len(m.get('expected_relocations',[]))
require(totals=={'object_bytes':24584,'text_bytes':18659,'metadata_bytes':2688,'exports':8,'imports':0,'relocations':0},'complete totals')
stdout=json.loads((p/'build.stdout').read_bytes());require(stdout['status']=='PASS' and stdout['compiler_calls']==8 and stdout['compiler_attempts']==8,'whole terminal stdout')
require(stdout['objects']==[c['object'] for c in report['components']] and (p/'build.stderr').read_bytes()==b'','complete output inventory')
inventory=[];saved={}
for q in sorted(p.rglob('*')):
 require(not q.is_symlink(),'no symlinks')
 if q.is_dir():continue
 require(q.is_file(),'regular originals only')
 raw=q.read_bytes();name=str(q.relative_to(p));require(len(raw)<=1024*1024,'bounded original')
 saved[name]=raw;inventory.append({'path':name,'original_mode':oct(stat.S_IMODE(q.stat().st_mode)),**ident(raw)})
require(sum(x['bytes'] for x in inventory)<=4*1024*1024,'bounded whole scene')
buf=io.BytesIO()
with tarfile.open(fileobj=buf,mode='w',format=tarfile.USTAR_FORMAT) as tar:
 for row in inventory:
  ti=tarfile.TarInfo(row['path']);ti.size=row['bytes'];ti.mode=int(row['original_mode'],8);ti.mtime=0;ti.uid=ti.gid=0
  tar.addfile(ti,io.BytesIO(saved[row['path']]))
tarraw=buf.getvalue();gz=gzip.compress(tarraw,compresslevel=9,mtime=0)
require(gzip.decompress(gz)==tarraw,'whole gzip decode')
with tarfile.open(fileobj=io.BytesIO(tarraw),mode='r:') as tar:
 members=tar.getmembers();require([x.name for x in members]==list(saved),'complete archive inventory')
 for m,row in zip(members,inventory):
  require(m.isfile() and m.mode==int(row['original_mode'],8),'regular archived modes')
  require(tar.extractfile(m).read()==saved[m.name],'all original bytes in archive')
for row in inventory:require((p/row['path']).read_bytes()==saved[row['path']],'post archive whole reread')
require(not out.exists(),'fresh archive output')
out.mkdir(mode=0o700)
transport=base64.b64encode(gz)+b'\n'
(out/'original-scene.tar.gz.base64').write_bytes(transport)
outcome={'schema':'heptakernel.hash-all-four-original-custody.v1','status':'PASS_ORIGINAL_ALL_FOUR_HASH_BUILD_BYTES_RETAINED','source_commit':prep['source_commit'],'original_build_terminal':execution['build']['terminal'],'build_report':ident((p/'build-output/report.json').read_bytes()),'catalog':ident((p/'source-tree/compatibility/hia-hash-library-components.json').read_bytes()),'builder':ident((p/'source-tree/tools/build_hia_libraries.py').read_bytes()),'resolved_components':names,'actual_HIA_compiler_calls':8,'all_compiler_exit_codes_zero':True,'all_compiler_stderr_empty':True,'all_complete_double_objects_equal_catalog':True,'all_inputs_and_originals_reread_unchanged':True,'totals':totals,'original_files':len(inventory),'original_bytes':sum(x['bytes'] for x in inventory),'inventory':inventory,'archive':{'tar':ident(tarraw),'gzip':ident(gz),'base64':ident(transport),'all_members_whole_byte_equal_originals':True,'mtime_uid_gid_normalized':True,'original_file_modes_retained':True},'new_data_checker_compiler_calls':0,'new_data_checker_native_calls':0,'new_build_GCC_calls':0,'new_build_native_calls':0,'new_build_guest_calls':0,'old_stopped_paths_resumed':False,'full_linux_rewrite_complete':False}
(out/'custody-result.json').write_text(json.dumps(outcome,indent=2)+'\n')
for q in out.iterdir():q.chmod(0o600)
print(json.dumps({'status':outcome['status'],'original_files':outcome['original_files'],'original_bytes':outcome['original_bytes'],'totals':totals,'archive':outcome['archive'],'result':ident((out/'custody-result.json').read_bytes())}))
