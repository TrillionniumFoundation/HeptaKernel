import hashlib,json,pathlib,stat,struct,zipfile
def unique(pairs):
 out={}
 for k,v in pairs:
  assert k not in out,('duplicate JSON member',k)
  out[k]=v
 return out
def parse(raw): return json.loads(raw,object_pairs_hook=unique)
def ident(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
             git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def exact(raw,row):
 actual=ident(raw)
 assert all(actual[k]==row[k] for k in actual),(actual,row)
 return actual
def write_exact(path,raw):
 assert not path.exists(),str(path)
 path.write_bytes(raw);path.chmod(0o600);assert path.read_bytes()==raw
 return dict(path=str(path),**ident(raw))
def write_json(path,value): return write_exact(path,(json.dumps(value,indent=2,sort_keys=True)+'\n').encode())
def sections(raw):
 assert len(raw)>=64
 h=struct.unpack_from('<16sHHIQQQIHHHHHH',raw)
 assert h[0]==b'\x7fELF\x02\x01\x01'+b'\0'*9 and h[2]==62
 assert h[11]==64 and h[6]+h[12]*64==len(raw)
 rows=[struct.unpack_from('<IIQQQQIIQQ',raw,h[6]+64*i) for i in range(h[12])]
 ns=rows[h[13]];names=raw[ns[4]:ns[4]+ns[5]];out={}
 for i,row in enumerate(rows):
  off=row[0];assert off<len(names)
  stop=names.find(b'\0',off);assert stop>=off
  name=names[off:stop].decode('ascii');assert name not in out
  assert row[4]<=len(raw)
  if row[1]!=8: assert row[5]<=len(raw)-row[4]
  out[name]=dict(index=i,row=row,data=raw[row[4]:row[4]+row[5]] if row[1]!=8 else b'')
 return h,out
def static_text_binding(original,linked,cfg,metadata,binding):
 oh,os=sections(original);lh,ls=sections(linked)
 assert oh[1]==1 and oh[4]==0 and lh[1]==3 and lh[4]==0
 text=os['.text']['data'];abi=os['.hia.abi']['data']
 assert text==ls['.text']['data'] and abi==ls['.hia.abi']['data']
 effect=14 if cfg['component']=='elf' else 0;result=3 if cfg['component']=='elf' else 1
 magic=b'HIALVW01' if cfg['component']=='elf' else b'HIALNK01'
 params=cfg['parameters'];name=cfg['export'].encode()
 rec=struct.pack('<5Q',2,len(name),len(params),result,effect)
 rec+=struct.pack('<16Q',*(params+[0]*(16-len(params))))+name.ljust(128,b'\0')
 rec+=struct.pack('<3Q',2,0,1 if cfg['component']=='elf' else 0)
 expected=magic+struct.pack('<3Q',1,1,320)+rec
 assert abi==expected and len(abi)==352
 assert metadata['text_bytes']==len(text) and metadata['text_sha256']==ident(text)['sha256']
 assert metadata['metadata_sha256']==ident(abi)['sha256']
 assert metadata['parameters']==params and metadata['effects']==effect and metadata['result']==result
 assert metadata['export']==cfg['export'] and metadata['complete_metadata_compared'] is True
 assert binding['complete_text_identical'] is binding['complete_abi_identical'] is True
 assert binding['original_complete_text_sha256']==binding['linked_complete_text_sha256']==ident(text)['sha256']
 assert binding['complete_abi_sha256']==ident(abi)['sha256']
 assert binding['entry_address']==0 and binding['subject_image_loaded'] is False
 for name,row in ls.items():
  r=row['row']
  if r[2]&4: assert name=='.text'
  if r[1] in (4,9): assert r[5]==0
  if r[1]==6:
   assert r[5]%16==0
   for at in range(0,r[5],16): assert struct.unpack_from('<qQ',row['data'],at)[0] not in (1,12,13,25,26,32)
 assert lh[9]==56 and lh[5]+lh[10]*56<=len(linked)
 stack=[struct.unpack_from('<IIQQQQQQ',linked,lh[5]+i*56) for i in range(lh[10])]
 stack=[p for p in stack if p[0]==0x6474e551];assert len(stack)==1 and not stack[0][1]&1
 assert set(os)=={'','.text','.symtab','.strtab','.shstrtab','.note.GNU-stack','.rela.text','.hia.abi'}
 assert len(os['.symtab']['data'])==72 and len(os['.rela.text']['data'])==0
 original_symbol=struct.unpack_from('<IBBHQQ',os['.symtab']['data'],48)
 assert original_symbol[1:4]==(18,0,os['.text']['index'])
 assert original_symbol[4]==metadata['export_offset'] and original_symbol[5]==metadata['export_bytes']
 exports=[]
 for table in ('.symtab','.dynsym'):
  row=ls[table]['row'];raw=ls[table]['data'];assert row[9]==24 and len(raw)%24==0
  strs=next(v['data'] for v in ls.values() if v['index']==row[6])
  for i in range(len(raw)//24):
   sy=struct.unpack_from('<IBBHQQ',raw,24*i)
   if i: assert sy[3]!=0
   assert sy[0]<len(strs);stop=strs.find(b'\0',sy[0]);assert stop>=0
   n=strs[sy[0]:stop]
   if n==cfg['export'].encode():
    assert sy[1:4]==(18,0,ls['.text']['index'])
    assert sy[4]==ls['.text']['row'][3]+original_symbol[4] and sy[5]==original_symbol[5]
    exports.append(table)
 assert sorted(exports)==['.dynsym','.symtab']
 return dict(text_bytes=len(text),text_sha256=ident(text)['sha256'],metadata_sha256=ident(abi)['sha256'],
             complete_text_and_ABI_equal=True,full_metadata_bytes_checked=352,
             fixed_export_binding=True,zero_entry=True,no_dynamic_hooks=True,loaded_or_called=False)
def one(cfg,commit,commit_sources):
 root=BASE/('loader-source-ci-'+cfg['component']+'-'+str(cfg['run_id']))
 run=parse((root/'api-run.json').read_bytes());jobs=parse((root/'api-jobs.json').read_bytes())
 ar=parse((root/'api-artifacts.json').read_bytes())
 assert run['id']==cfg['run_id'] and run['head_sha']==commit and run['run_attempt']==1
 assert run['status']=='completed' and run['conclusion']=='success'
 assert jobs['total_count']==1 and len(jobs['jobs'])==1
 job=jobs['jobs'][0];assert job['run_id']==run['id'] and job['status']=='completed' and job['conclusion']=='success'
 assert all(s['status']=='completed' and s['conclusion']=='success' for s in job['steps'])
 assert ar['total_count']==1 and len(ar['artifacts'])==1;artifact=ar['artifacts'][0]
 assert artifact['workflow_run']['id']==run['id'] and artifact['workflow_run']['head_sha']==commit and not artifact['expired']
 zip_path=root/'artifact.zip';zip_raw=zip_path.read_bytes();zip_id=ident(zip_raw)
 assert zip_id['bytes']==artifact['size_in_bytes'] and 'sha256:'+zip_id['sha256']==artifact['digest']
 np='build/'+cfg['stem']+'-native/';cp='build/'+cfg['stem']+'-ci/'
 raw=(root/'build-report.json').read_bytes();ci_raw=(root/'ci-report.json').read_bytes()
 r=parse(raw);c=parse(ci_raw)
 assert r['status']==c['status']=='PASS' and c['source_commit']==commit and c['strict_clean_git_tree'] is True
 assert r['native_compilations']==c['native_compilations']==2 and r['compiler_invocation_attempts']==2
 assert r['identical_empty_PATH_compiles']==2
 for k in ('complete_input_readback','complete_source_inventory_rechecked','complete_compiler_inventory_rechecked',
           'complete_artifact_inventory_rechecked','command_streams_reread_unchanged'):
  assert r[k] is True,k
 for k in ('subject_entries_executed','native_prelink_entries_executed','native_libraries_loaded','guest_executions','privileged_executions'):
  assert type(r[k]) is int and r[k]==0 and type(c[k]) is int and c[k]==0,k
 assert r['runtime_activation'] is c['runtime_activation'] is False
 assert r['full_linux_acceptance']==c['full_linux_acceptance']=='HOLD'
 base=pathlib.PurePosixPath(r['output'])
 repo=str(base.parent.parent)+'/'
 assert r['output']==repo+np[:-1]
 def relative(path):
  assert path.startswith(repo),path
  return path[len(repo):]
 with zipfile.ZipFile(zip_path) as z:
  listed=z.infolist();assert len(listed)==len({x.filename for x in listed})
  index={}
  for info in listed:
   pp=pathlib.PurePosixPath(info.filename);assert not pp.is_absolute() and '..' not in pp.parts
   assert not stat.S_ISLNK(info.external_attr>>16)
   if info.is_dir(): continue
   data=z.read(info);assert len(data)==info.file_size
   index[info.filename]=ident(data)
  assert z.read(np+'report.json')==raw and z.read(cp+'report.json')==ci_raw
  def get(path): return z.read(relative(path))
  exact(raw,c['build_report'])
  assert r['original_object']==c['original_object'] and r['analysis_elf']==c['analysis_elf']
  assert r['metadata']==c['metadata'] and r['text_binding']==c['text_binding']
  actual_native={p[len(np):] for p in index if p.startswith(np) and p!=np+'report.json'}
  assert actual_native==set(r['artifact_inventory'])
  assert r['artifact_inventory_excludes']==['report.json']
  for key,row in r['artifact_inventory'].items():
   assert row['path']==r['output']+'/'+key
   assert index[np+key]=={k:row[k] for k in ('bytes','sha256','git_blob')}
  assert set(r['source_inputs'])==set(r['source_snapshots'])==set(r['source_input_paths'])
  for name,row in r['source_inputs'].items():
   assert row['path']==repo+name
   assert {k:row[k] for k in ('bytes','sha256','git_blob')}=={k:commit_sources[name][k] for k in ('bytes','sha256','git_blob')}
   snap=r['source_snapshots'][name];assert snap['path']==r['output']+'/inputs/source/'+name
   b=get(snap['path']);exact(b,row);exact(b,snap)
  compkind='views' if cfg['component']=='elf' else 'scalar'
  compdir=r[compkind+'_compiler_directory'];prefix=relative(compdir)+'/'
  assert {p[len(prefix):] for p in index if p.startswith(prefix)}==set(r['compiler_inputs'])
  assert set(r['compiler_inputs'])==set(r['compiler_snapshots'])
  for name,row in r['compiler_inputs'].items():
   assert row['path']==compdir+'/'+name
   b=get(row['path']);exact(b,row)
   snap=r['compiler_snapshots'][name];assert snap['path']==r['output']+'/inputs/'+compkind+'-compiler/'+name
   assert get(snap['path'])==b;exact(b,snap)
  assert set(r['tools'])==set(r['tool_snapshots'])
  for name,row in r['tools'].items():
   snap=r['tool_snapshots'][name];assert snap['path']==r['output']+'/inputs/tools/'+name
   b=get(snap['path']);exact(b,row);exact(b,snap)
  compiler=r['tools'][compkind+'_compiler']
  assert compiler==r['compiler_inputs']['compiler-rebuilt-2']
  assert r['compiler_qualification']['compiler_sha256']==compiler['sha256']
  lock=parse(get(r['source_snapshots']['compatibility/hia-link-'+compkind+'-toolchain-lock.json']['path']))
  assert lock['compiler_sha256']==compiler['sha256']
  original=get(r['original_object']['path']);linked=get(r['analysis_elf']['path'])
  exact(original,r['original_object']);exact(linked,r['analysis_elf'])
  assert r['original_object']['mode']&0o111==0 and r['analysis_elf']['mode']&0o111==0
  assert r['object_inventory']=={'original.o':r['original_object']}
  baseline=cfg['baseline'];bp=pathlib.Path(baseline['report']);br=bp.read_bytes()
  assert len(br)==baseline['report_bytes'] and ident(br)['sha256']==baseline['report_sha256']
  before=parse(br);oldpath=pathlib.Path(before['original_object']['path']);oldraw=oldpath.read_bytes()
  exact(oldraw,before['original_object']);assert oldraw==original
  assert r['metadata']==before['metadata']
  cmds=r['commands'];assert [x['label'] for x in cmds]==['compile-1','compile-2','link']
  assert r['compile_runs']==cmds[:2] and r['link_command']==cmds[2]
  for row in cmds:
   assert row['started'] is True and row['exit_code']==0 and row['cwd']==r['output']
   assert not row.get('timed_out',False)
   for stream in ('stdout','stderr'):
    assert row[stream]['path']==r['output']+'/'+row['label']+'.'+stream
    exact(get(row[stream]['path']),row[stream])
  source=r['source_inputs'][cfg['source']]
  for row in cmds[:2]:
   assert row['argv']==[compiler['path']] and row['environment']=={'PATH':''}
   assert row['stdin_bytes']==source['bytes'] and row['stdin_sha256']==source['sha256']
   assert get(row['stdout']['path'])==original
  link=cmds[2]
  assert link['argv']==[r['tools']['linker']['path'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack','-e','0','-o',r['analysis_elf']['path'],r['original_object']['path']]
  assert link['environment']=={'PATH':'','LC_ALL':'C'} and link['stdin_bytes']==0 and link['stdin_sha256'] is None
  bs=r['bootstrap_source_execution'];bspath='tools/bootstrap_hia_link_'+compkind+'.py'
  assert bs['path']==repo+bspath and bs['mode']=='verified-python-source-bytes' and bs['bytecode_cache_used'] is False
  assert bs['sha256']==r['source_inputs'][bspath]['sha256'] and bs['git_blob']==r['source_inputs'][bspath]['git_blob']
  text=static_text_binding(original,linked,cfg,r['metadata'],r['text_binding'])
  original_id=write_exact(root/'original.o',original)
  index_id=write_json(root/'archive-index.json',dict(schema='heptakernel.github-artifact-byte-index.v1',
     run_id=cfg['run_id'],artifact_id=artifact['id'],archive=zip_id,members=index,
     complete_member_bytes_read=True,subject_entries_executed=0))
 log_raw=(root/'job.log').read_bytes()
 assert len(log_raw)==cfg['log']['bytes'] and ident(log_raw)['sha256']==cfg['log']['sha256']
 logged={r['schema']:[],c['schema']:[]}
 for line in log_raw.decode('utf-8').splitlines():
  at=line.find('{')
  if at<0: continue
  try: obj=parse(line[at:])
  except (ValueError,TypeError): continue
  if isinstance(obj,dict) and obj.get('schema') in logged: logged[obj['schema']].append(obj)
 assert logged[r['schema']]==[r] and logged[c['schema']]==[c],{k:len(v) for k,v in logged.items()}
 assert ident(zip_path.read_bytes())==zip_id and (root/'build-report.json').read_bytes()==raw and (root/'ci-report.json').read_bytes()==ci_raw and (root/'job.log').read_bytes()==log_raw
 result=dict(schema='heptakernel.loader-source-ci-artifact-readback.v1',status='PASS',
  component=cfg['component'],run_id=run['id'],job_id=job['id'],source_commit=commit,run_attempt=run['run_attempt'],
  run_url=run['html_url'],job_url=job['html_url'],workflow_path=run['path'],all_job_steps_success=len(job['steps']),
  scope='independent-read-only-remote-CI-archive-and-receipt-byte-readback',
  artifact_id=artifact['id'],artifact_name=artifact['name'],artifact_digest=artifact['digest'],artifact_zip=zip_id,
  archive_index=index_id,all_archive_members_read=len(index),archive_uncompressed_bytes=sum(x['bytes'] for x in index.values()),
  raw_log=ident(log_raw),build_report=ident(raw),ci_report=ident(ci_raw),
  complete_native_inventory=len(r['artifact_inventory']),complete_compiler_inventory=len(r['compiler_inputs']),
  complete_source_inventory=len(r['source_inputs']),tool_snapshots=len(r['tools']),
  sources_match_exact_GitHub_commit=True,compiler_directory_and_saved_copy_exact=True,
  all_source_tool_compiler_snapshots_exact=True,complete_command_streams_readback=True,
  exact_two_empty_PATH_compiler_outputs=True,static_link_command_bound=True,
  bootstrap_source_execution=bs,bootstrap_bytecode_cache_used=False,
  original_object=r['original_object'],historical_object_complete_bytes_equal=True,
  historical_baseline=dict(report_path=baseline['report'],report_bytes=baseline['report_bytes'],
    report_sha256=baseline['report_sha256'],original_object=before['original_object']),
  independently_reparsed_object_and_link=text,log_build_and_CI_receipts_match_archive_exactly=True,
  subject_compilations_recorded=2,subject_calls_recorded=0,native_prelink_calls_recorded=0,
  subject_libraries_loaded_recorded=0,privileged_subject_entries_recorded=0,guest_subject_entries_recorded=0,
  review_compiler_invocations=0,review_linker_invocations=0,review_checker_imports=0,review_subject_entries=0,
  archive_mode_note='Byte identities are verified from ZIP members; original process modes remain recorded receipt evidence.',
  runtime_qualified=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD')
 for key,count in [('source_inputs','complete_source_inventory'),('compiler_inputs','complete_compiler_inventory'),('saved_artifacts','complete_native_inventory')]: assert c[key]==result[count]
 readback_id=write_json(root/'readback.json',result)
 return dict(component=cfg['component'],root=str(root),readback=readback_id,
             run_id=cfg['run_id'],job_id=job['id'],source_inputs=len(r['source_inputs']),
             compiler_inputs=len(r['compiler_inputs']),artifacts=len(r['artifact_inventory']),
             original_object_sha256=r['original_object']['sha256'],original_object_bytes=r['original_object']['bytes'],
             text_sha256=text['text_sha256'],text_bytes=text['text_bytes'])
BASE=pathlib.Path('/workspace/scratch/8180d1087e74/heptakernel-8180/retained-ci')

CONFIG=json.loads("{\"commit\":\"21825192ebe83ba9e8fc5b2a53f428f310b1182d\",\"source_inventory\":[{\"path\":\".github/workflows/native-hia-elf-accounting.yml\",\"bytes\":12154,\"git_blob\":\"240b1895f0a5eddfb376742220f4c3f2e1764058\",\"sha256\":\"9c7f41634b09ee628e894cf7a583ede45493ceab0fa5b8c1f7a22572ae9348c1\"},{\"path\":\".github/workflows/native-hia-linux-brk-preflight.yml\",\"bytes\":11503,\"git_blob\":\"ae03e8c71f40e7c0518e291434935316095bcdad\",\"sha256\":\"c7824d862136d376ae9937e1f118fab9dec5a14ad647a0072e89867b0c5d3bbb\"},{\"path\":\".github/workflows/native-hia-linux-data-rlimit.yml\",\"bytes\":11445,\"git_blob\":\"7b3c38cb05fc6bce14d72a36ad8121060a374b42\",\"sha256\":\"16a02f30b8619bc5549a6ff1092fbfdfaf1013cf852733bc27cf374610546c64\"},{\"path\":\".github/workflows/native-hia-linux-mmap-hint.yml\",\"bytes\":11391,\"git_blob\":\"81ed5f1707498d116ea3e3ebfbe8fd8934106101\",\"sha256\":\"6c786bdfbffe1397f39c65ccd9436adc7b89221d9ec1bd9a7c0fcef3419d0445\"},{\"path\":\"compatibility/disk-init-brk-init-abi.json\",\"bytes\":6174,\"git_blob\":\"bf57b0b5cd2f10914dea51a78d6f9c5c4c8b79d1\",\"sha256\":\"206444255633e4a37ee6eb6e54d23f7febda053b228042438b2b40fa1d74a27b\"},{\"path\":\"compatibility/disk-init-elf-accounting-abi.json\",\"bytes\":10136,\"git_blob\":\"a99484286d24d7c8a8a65c470ea187e4677856f3\",\"sha256\":\"91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07\"},{\"path\":\"compatibility/disk-init-elf-accounting-static-proof.json\",\"bytes\":13852,\"git_blob\":\"f93f0bae24ad2ea49b29968879f5d1a5e0f2c566\",\"sha256\":\"556d0f0a4a6632719c083c70f355b8be8ccb332bb25d3b48a048dd7747490abb\"},{\"path\":\"compatibility/disk-init-elf-layout-abi.json\",\"bytes\":1554,\"git_blob\":\"c48983168391ff8c44e13efb5b13bf6670e43fa5\",\"sha256\":\"fa3699e9be35d56e3aadf58a8fa6b0d26d28af611404b4137e90b14066f759a1\"},{\"path\":\"compatibility/elf64-load-metadata-abi.json\",\"bytes\":2316,\"git_blob\":\"506062a061799bc27d90acda2fdbdb7c5bc95f48\",\"sha256\":\"c2615b758da2bdbb315ffd5d0a934671d505d1d478467f9605d0a3ac301a0b0b\"},{\"path\":\"compatibility/hia-link-scalar-toolchain-lock.json\",\"bytes\":2379,\"git_blob\":\"2dc048e20e4c208c0eccb1bf280792bbc342ef08\",\"sha256\":\"ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb\"},{\"path\":\"compatibility/hia-link-views-toolchain-lock.json\",\"bytes\":2823,\"git_blob\":\"7e6827c207e0cb5755d9f49c5389c14a1163dc3e\",\"sha256\":\"2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67\"},{\"path\":\"compatibility/linux-brk-preflight-abi.json\",\"bytes\":4336,\"git_blob\":\"62a6038371eebe92ae9b91b34840cb297b3d9a24\",\"sha256\":\"e9daa94a9175047dd75730f619dcffaf13adfd6c62b6887291730543b804449d\"},{\"path\":\"compatibility/linux-brk-preflight-static-proof.json\",\"bytes\":3663,\"git_blob\":\"f35a96c546079cce30953221b7b6509d1c2a7617\",\"sha256\":\"76d87dcafe0c981b74ba3f46bedebe66be1ab7906b5bf7ea4b065e5de216c55b\"},{\"path\":\"compatibility/linux-data-rlimit-abi.json\",\"bytes\":4658,\"git_blob\":\"fc6c86ad6656d093cadca9bbce75b5b03971b1d4\",\"sha256\":\"f2828ae132c49e5491eb50f7d19b9925a8146dbbdfa76005921bb96879b7b19d\"},{\"path\":\"compatibility/linux-data-rlimit-static-proof.json\",\"bytes\":4113,\"git_blob\":\"a773d247009bab0d0cc9129f7dfb80a7a1ff8145\",\"sha256\":\"0a9b102d28c6592c88c1177532a708cc4dda2503382a5ec410e9d806497236aa\"},{\"path\":\"compatibility/linux-mmap-hint-abi.json\",\"bytes\":5574,\"git_blob\":\"59119cf814c28d2df2acdad863fc2777570b0a1b\",\"sha256\":\"c3831204292b6510dc39ba3da591dc0a6f236efb610f33fa84ffd4cc16447855\"},{\"path\":\"compatibility/linux-mmap-hint-static-proof.json\",\"bytes\":4623,\"git_blob\":\"7135418b9768514078b0b184aa93a60ed15f5691\",\"sha256\":\"58a591ea34375e9edd3d222edbfcc60c453cf16f2e33660ff036502abcc3648d\"},{\"path\":\"compatibility/linux-source-lock.json\",\"bytes\":2595,\"git_blob\":\"dabc591ebc7ecb40cb4a6760d783b44412428b89\",\"sha256\":\"6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27\"},{\"path\":\"docs/disk-init-elf-accounting.md\",\"bytes\":7316,\"git_blob\":\"4cb85e04f01a36ed05f18848f0e6db799b5e9bd5\",\"sha256\":\"2609c78137202e64fcd2772519b83d2edf53102468b944cb1c487437d7be98bc\"},{\"path\":\"docs/linux-brk-preflight.md\",\"bytes\":4704,\"git_blob\":\"a899ce51f39815950c38b8f04b16045076f4d3b4\",\"sha256\":\"f23b48a3ef1b05279df70d1401bde3f76932cc26bbe034a93d7ed9a735c565b7\"},{\"path\":\"docs/linux-data-rlimit.md\",\"bytes\":6337,\"git_blob\":\"c20d167332e07a7569674203455d00f1c33fa484\",\"sha256\":\"b457bc32649e26cfad364b9920e83d0727f869c6c976dd25f76b80d8926ef1f6\"},{\"path\":\"docs/linux-mmap-hint.md\",\"bytes\":7124,\"git_blob\":\"c6c547dbff76f95766020d8915250a31daee58b5\",\"sha256\":\"a7e046ac5cfbdf4b856f43559f2f1ff8825145cbb9665e7862dbf38c87473cd3\"},{\"path\":\"docs/native-hia-scalar-link.md\",\"bytes\":15932,\"git_blob\":\"740b1343364c1261042d190feb98a0c408fc9d3f\",\"sha256\":\"c214cab74b7c76e5d182879f92f5c60a8f998e53f200baae86eb4e8f1db1ed1f\"},{\"path\":\"src/disk_init_brk_init.hepta\",\"bytes\":7902,\"git_blob\":\"3e09b82e35decf63b9c1f32eb66fb0635a2326c1\",\"sha256\":\"0fea32fde69df97b44509bba692397e95bf6c92c6e89bde75d73655cbfb89a82\"},{\"path\":\"src/disk_init_elf_accounting.hepta\",\"bytes\":32146,\"git_blob\":\"23fe59204a9e81c0a0f4ba15a53c42299bfa0752\",\"sha256\":\"4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543\"},{\"path\":\"src/disk_init_elf_layout.hepta\",\"bytes\":10647,\"git_blob\":\"4a2b548c1ede31769f1f0da78a6e83add19e0766\",\"sha256\":\"8b666a7ac0ae2d0421f2fd175fa4dfd5053a40b8b4145c3adc923ee65d5794a6\"},{\"path\":\"src/elf64_load_metadata.hepta\",\"bytes\":22798,\"git_blob\":\"edbd921a220ecae9ddf7effca59472ee37108b7b\",\"sha256\":\"d43ba3291340e7302dd6b0925e5884a48ff78bde3a4abc35977a45d3bd207014\"},{\"path\":\"src/elf64_load_segments.hepta\",\"bytes\":20058,\"git_blob\":\"607b1f1af00a972c09d718a6f7873e44216274c9\",\"sha256\":\"0e553469db062e70bda7b11e3e9a758c3c111fbff8b881260bce4a5ceca63a6a\"},{\"path\":\"src/linux_brk_preflight.hepta\",\"bytes\":1290,\"git_blob\":\"b7ef6e9beac48ca595e5af6aeb5d134f093c6a98\",\"sha256\":\"782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017\"},{\"path\":\"src/linux_data_rlimit.hepta\",\"bytes\":1020,\"git_blob\":\"cf52520d9009ef40ffa6ebae8b4021a3a642f270\",\"sha256\":\"e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8\"},{\"path\":\"src/linux_mmap_hint.hepta\",\"bytes\":939,\"git_blob\":\"4c1644ffc0dea50761d194ef644d7aef083ef14c\",\"sha256\":\"2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf\"},{\"path\":\"tools/author_disk_init_elf_accounting.py\",\"bytes\":36260,\"git_blob\":\"641352ec1593f20349f90435b3da1cc93c151ad8\",\"sha256\":\"1032b84068bd8a5fe3e1d3b1d445e9da871d0e18d61f3a0db0c94c6ae0bcffa7\"},{\"path\":\"tools/author_linux_brk_preflight.py\",\"bytes\":12397,\"git_blob\":\"6573cf946d42aa07dda2676314fcc71a2951f2c2\",\"sha256\":\"625d659cde2662e9c23da900a22d87124a52e13cf3a395e16857f2c0a7db4efa\"},{\"path\":\"tools/author_linux_data_rlimit.py\",\"bytes\":15718,\"git_blob\":\"49712a0effe7d9109aa0a2d17bde2c52c1113634\",\"sha256\":\"0cbf759d967e6577ba55ce306362a250ca36b9e21e747b7b5e6b62233cb0547f\"},{\"path\":\"tools/author_linux_mmap_hint.py\",\"bytes\":17006,\"git_blob\":\"0918b42e413743c087257f92661b9dca27bb8835\",\"sha256\":\"0844e8dd1f0f69a07dc2bd2a753c904284ebd4228be9ec03a7bb903a97c25367\"},{\"path\":\"tools/bootstrap_hia_link_scalar.py\",\"bytes\":7545,\"git_blob\":\"40af5215a9a96202fe37c9ed48997266e6a50e5e\",\"sha256\":\"a977495086f3e937bd2a8aeefe45ad3868d4fbdac844b2d71ac1469ed89fb57c\"},{\"path\":\"tools/bootstrap_hia_link_views.py\",\"bytes\":8292,\"git_blob\":\"d1ff192c44aea76f14f6cd563109c5f4d3919457\",\"sha256\":\"9d32791c14e4a71ef4751d66968099939823c44974e871ebc705194d1454434e\"},{\"path\":\"tools/check_disk_init_elf_accounting_compile.py\",\"bytes\":24849,\"git_blob\":\"e7fee37cf0f7eed8a954d2e820a3a403c100d3c9\",\"sha256\":\"ce4eed5058de8a4616559ed0386ba0c0dba0e178c6b8800001765da12e9283ea\"},{\"path\":\"tools/check_linux_brk_preflight_compile.py\",\"bytes\":2826,\"git_blob\":\"a2702ac1bea2c2d1688f4c1b93e7e8d189f3ce9a\",\"sha256\":\"73c11352efbec650d722510f05f0aba9d1b88bfec8cb3689d52470e4ee3f7b34\"},{\"path\":\"tools/check_linux_data_rlimit_compile.py\",\"bytes\":2823,\"git_blob\":\"dc7cf27f03032668787d3cc2de7ba9573396b906\",\"sha256\":\"3ddea90926fe6870ba6c148a924393cb853534cb5c910fe8fc5787aebd337ff9\"},{\"path\":\"tools/check_linux_mmap_hint_compile.py\",\"bytes\":2819,\"git_blob\":\"26c87116785fbcdc9eca953b88b78d99ff53464a\",\"sha256\":\"0cf95962ce93c44d03e1cd662652a8ca7e47f8c84467a2c6b4774e97445fbbc3\"},{\"path\":\"tools/hia_link_scalar_overlay.py\",\"bytes\":17992,\"git_blob\":\"6fff5b8c428dc19e03d46b1f9bcfbc885e651275\",\"sha256\":\"6a5e45b7f48e996af74efe7989fca97ec49b8c03ba51fa560e1646f350d33872\"},{\"path\":\"tools/hia_link_views_overlay.py\",\"bytes\":13305,\"git_blob\":\"3b0ec64518bfa5b52eeb11fd8fafe14bad0728db\",\"sha256\":\"81c918aacd884d8a064f718414a0cb1651dca22219468b37418ed0189c60af9b\"},{\"path\":\"tools/hia_linux_scalar_compile.py\",\"bytes\":29153,\"git_blob\":\"038dbfc4f29edbac9016a25a4f3d798b3ed589d7\",\"sha256\":\"18555d93facf50382078019d89292ce3d9b496ea326188631db948238945e4dd\"}],\"components\":[{\"component\":\"elf\",\"run_id\":49786304036,\"stem\":\"disk-init-elf-accounting\",\"source\":\"src/disk_init_elf_accounting.hepta\",\"export\":\"native_disk_init_elf_accounting\",\"parameters\":[6,7],\"baseline\":{\"component\":\"elf\",\"metadata\":{\"complete_canonical_object_layout_checked\":true,\"complete_metadata_compared\":true,\"contract\":1,\"effects\":14,\"export\":\"native_disk_init_elf_accounting\",\"export_bytes\":81,\"export_offset\":24595,\"external_relocations\":0,\"imports\":0,\"kind\":2,\"local_source_call_sites\":56,\"magic\":\"HIALVW01\",\"metadata_bytes\":352,\"metadata_call_sites\":0,\"metadata_sha256\":\"3bc7c93bb57dd867bee7c24b16363b974002d0631525e5be8945b439449914b8\",\"parameters\":[6,7],\"records\":1,\"register_words\":4,\"result\":3,\"symbol_index\":2,\"text_bytes\":24676,\"text_sha256\":\"2939e1222a6c3a65aabd0ed4d60c1a21c6ac7f001464beef7dce7bfefc099d20\",\"version\":1},\"original_object\":{\"bytes\":25784,\"git_blob\":\"034a64b0a8402d793452bb16bd9af22b51ac8579\",\"mode\":384,\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/disk_init_elf_accounting-source-loading-recovery-v1/original.o\",\"sha256\":\"6fba4cb1ed5bdc1512d736d2be8d05ba961c91b5041e8922f4abb12a0e2ba689\"},\"report\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/disk_init_elf_accounting-source-loading-recovery-v1/report.json\",\"report_bytes\":100738,\"report_sha256\":\"1de7ba9f63788ae71f9146df63d5b7aef6cb93f52c530f43d5aa42dc12a7030a\",\"schema\":\"heptakernel.disk-init-elf-accounting-compile.v1\",\"status\":\"PASS\"},\"log\":{\"component\":\"elf\",\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/retained-ci/loader-source-ci-elf-49786304036/job.log\",\"bytes\":233531,\"sha256\":\"392d0abfb38874f466c47f461d0f5160f6ba44d1e330c6833a1f58f829df6ab4\"}},{\"component\":\"brk\",\"run_id\":49786304151,\"stem\":\"linux-brk-preflight\",\"source\":\"src/linux_brk_preflight.hepta\",\"export\":\"native_linux_brk_preflight\",\"parameters\":[1,1,1,1,1,1],\"baseline\":{\"component\":\"brk\",\"metadata\":{\"complete_canonical_object_layout_checked\":true,\"complete_metadata_compared\":true,\"effects\":0,\"export\":\"native_linux_brk_preflight\",\"export_bytes\":99,\"export_offset\":723,\"external_relocations\":0,\"imports\":0,\"kind\":2,\"magic\":\"HIALNK01\",\"metadata_bytes\":352,\"metadata_sha256\":\"9433870ceea5bf1f52b8ac0fd34007537e7b7ee98b5eb1dd75131ed443de8d74\",\"parameters\":[1,1,1,1,1,1],\"records\":1,\"result\":1,\"source_call_sites\":0,\"symbol_index\":2,\"text_bytes\":822,\"text_sha256\":\"2845da4f461c1d1ad2f47b5efe638100c09e056cea4a9bbb9432b2ba2ec58db7\",\"version\":1},\"original_object\":{\"bytes\":1928,\"git_blob\":\"8f51ca918f51935f49a1eaf9f8df878877ae4c11\",\"mode\":384,\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_brk_preflight-source-loading-recovery-v1/original.o\",\"sha256\":\"46cc4efd32a54ef3f6f20634e69b56ab64ebf6620854080dd0f374ecfdbfeb22\"},\"report\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_brk_preflight-source-loading-recovery-v1/report.json\",\"report_bytes\":67390,\"report_sha256\":\"8da6bce132c3ea0498ce4d161d958183b9b678b42ef416e2d863a2dbb30b85f9\",\"schema\":\"heptakernel.linux-brk-preflight-compile.v1\",\"status\":\"PASS\"},\"log\":{\"component\":\"brk\",\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/retained-ci/loader-source-ci-brk-49786304151/job.log\",\"bytes\":207323,\"sha256\":\"e98211034cfcdb573a6657bc8ea150b0071a0feba4b6728f0287f31c8885bc6c\"}},{\"component\":\"data\",\"run_id\":49786304272,\"stem\":\"linux-data-rlimit\",\"source\":\"src/linux_data_rlimit.hepta\",\"export\":\"native_linux_check_data_rlimit\",\"parameters\":[1,1,1,1,1],\"baseline\":{\"component\":\"data\",\"metadata\":{\"complete_canonical_object_layout_checked\":true,\"complete_metadata_compared\":true,\"effects\":0,\"export\":\"native_linux_check_data_rlimit\",\"export_bytes\":89,\"export_offset\":513,\"external_relocations\":0,\"imports\":0,\"kind\":2,\"magic\":\"HIALNK01\",\"metadata_bytes\":352,\"metadata_sha256\":\"a18da0a87c694c7bea734ab60fe485a5d428dbd0e6de23ee879a744eeb57046e\",\"parameters\":[1,1,1,1,1],\"records\":1,\"result\":1,\"source_call_sites\":0,\"symbol_index\":2,\"text_bytes\":602,\"text_sha256\":\"6fa6816a3c69abcfbc80af94d31b506bd5117973e82c36f1f74c666e2771f572\",\"version\":1},\"original_object\":{\"bytes\":1712,\"git_blob\":\"a183458aec60c5e9ad5ec1c0c8a522248bac0e99\",\"mode\":384,\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_data_rlimit-source-loading-recovery-v1/original.o\",\"sha256\":\"5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539\"},\"report\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_data_rlimit-source-loading-recovery-v1/report.json\",\"report_bytes\":67053,\"report_sha256\":\"080cb9ce0fecc9ede8748ea1e1314ec4242467b0619f2898ffb39952f017d899\",\"schema\":\"heptakernel.linux-data-rlimit-compile.v1\",\"status\":\"PASS\"},\"log\":{\"component\":\"data\",\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/retained-ci/loader-source-ci-data-49786304272/job.log\",\"bytes\":206774,\"sha256\":\"d1e5a38061d48653314c1d225d8afefde7d21f467963d60b62d588386677f4ac\"}},{\"component\":\"mmap\",\"run_id\":49786304047,\"stem\":\"linux-mmap-hint\",\"source\":\"src/linux_mmap_hint.hepta\",\"export\":\"native_linux_round_hint_to_min\",\"parameters\":[1,1],\"baseline\":{\"component\":\"mmap\",\"metadata\":{\"complete_canonical_object_layout_checked\":true,\"complete_metadata_compared\":true,\"effects\":0,\"export\":\"native_linux_round_hint_to_min\",\"export_bytes\":59,\"export_offset\":527,\"external_relocations\":0,\"imports\":0,\"kind\":2,\"magic\":\"HIALNK01\",\"metadata_bytes\":352,\"metadata_sha256\":\"593a822ed70afbc295e2bed6a8211f39c4e026fd720e8e0f63ff0b7558f7f3ea\",\"parameters\":[1,1],\"records\":1,\"result\":1,\"source_call_sites\":0,\"symbol_index\":2,\"text_bytes\":586,\"text_sha256\":\"478b0ab5c7aa80bbf3fa3b59420bd8ec9270047b856a1ff83cbbf5a7f5ce34f0\",\"version\":1},\"original_object\":{\"bytes\":1696,\"git_blob\":\"e22d6e044341a30c41d5b99500fc90c9cd33c69b\",\"mode\":384,\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_mmap_hint-source-loading-recovery-v1/original.o\",\"sha256\":\"d9b192f77e61e49e33350f7d5a913a7738033534ba4ee18c3b56eded4102df97\"},\"report\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/local-rechecks/linux_mmap_hint-source-loading-recovery-v1/report.json\",\"report_bytes\":66683,\"report_sha256\":\"d41bd2e01e41c415a9d066bcf2f22b8775182290a3e56298ad8dbda288a0b97c\",\"schema\":\"heptakernel.linux-mmap-hint-compile.v1\",\"status\":\"PASS\"},\"log\":{\"component\":\"mmap\",\"path\":\"/workspace/scratch/8180d1087e74/heptakernel-8180/retained-ci/loader-source-ci-mmap-49786304047/job.log\",\"bytes\":206373,\"sha256\":\"f2b7394bd5b76fccd9ff4cd55fb36e924a8a0b224539cc230849a2f407a621d4\"}}]}")
COMMIT_SOURCES={r['path']:r for r in CONFIG['source_inventory']}
for row in CONFIG['components']:
 print(json.dumps(one(row,CONFIG['commit'],COMMIT_SOURCES),sort_keys=True),flush=True)
