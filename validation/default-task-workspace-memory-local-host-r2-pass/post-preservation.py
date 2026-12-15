import gzip,hashlib,json,pathlib,tarfile,datetime
OUT=pathlib.Path('/tmp/heptakernel-ram-r2-post-preservation');OUT.mkdir(exist_ok=False)
spec_path=pathlib.Path('/tmp/heptakernel-ram-r2-pipeline/preservation-spec.json');spec=json.loads(spec_path.read_bytes());delivery=pathlib.Path(spec['delivery'])
def identity(p):
 p=pathlib.Path(p);size=p.stat().st_size;h1=hashlib.sha1(b'blob '+str(size).encode()+b'\0');h2=hashlib.sha256();n=0
 with p.open('rb') as f:
  while True:
   b=f.read(65536)
   if not b:break
   h1.update(b);h2.update(b);n+=len(b)
 assert n==size
 return dict(bytes=n,sha256=h2.hexdigest(),git_blob=h1.hexdigest())
index=json.loads((delivery/'parts/index.json').read_bytes());assert identity(spec['archive'])==index['archive']
mb=gzip.decompress((delivery/'complete-manifest.json.gz').read_bytes());manifest=json.loads(mb);rows={x['path']:x for x in manifest['files']};assert len(rows)==manifest['payload_files']
seen=set();manifest_seen=False
with tarfile.open(spec['archive'],'r|xz') as tf:
 for t in tf:
  assert t.isfile() and t.name not in seen;seen.add(t.name)
  if t.name=='MANIFEST.json':
   assert tf.extractfile(t).read()==mb and t.mode==0o644;manifest_seen=True
  else:
   row=rows[t.name];assert t.size==row['bytes'] and t.mode==int(row['mode'],8)
assert manifest_seen and seen==set(rows)|{'MANIFEST.json'}
exposed=[]
for x in spec['expose']:
 src=pathlib.Path(x['local_path']);names=[]
 for group,root_name in spec['groups'].items():
  root=pathlib.Path(root_name)
  if src.is_relative_to(root):names.append(group+'/'+src.relative_to(root).as_posix())
 for f in spec['files']:
  if pathlib.Path(f['local_path'])==src:names.append(f['path'])
 assert names,(x,'source absent from frozen manifest')
 want={k:rows[names[0]][k] for k in ('bytes','sha256','git_blob')}
 assert all({k:rows[name][k] for k in want}==want for name in names)
 assert identity(src)==identity(delivery/x['path'])==want
 exposed.append(dict(exposed=x['path'],archive_paths=names,**want))
host=json.loads(pathlib.Path('/tmp/heptakernel-ram-host-r2/report.json').read_bytes());prepared=json.loads(pathlib.Path('/tmp/heptakernel-ram-prepared-r2/report.json').read_bytes())
pipeline=json.loads(pathlib.Path('/tmp/heptakernel-ram-r2-pipeline/pipeline.json').read_bytes());q=spec['qualification']
assert q==manifest['qualification']==index['qualification']
for k in ('status','host_qualified','actual_subject_calls','attempted_subject_calls','complete_readback'):assert q[k]==host[k],k
assert q['prepared_status']==prepared['status'] and q['prior_r1_raw_journals_recovered'] is False
for k,path in [('host_command','/tmp/heptakernel-ram-host-command-r2/command.json'),('prepare_command','/tmp/heptakernel-ram-prepare-command-r2/command.json')]:assert q[k]==json.loads(pathlib.Path(path).read_bytes())
for name,value in q['original_report_identities'].items():
 item=next(x for x in spec['expose'] if x['path']==name);assert identity(item['local_path'])=={k:value[k] for k in ('bytes','sha256','git_blob')}
assert len(pipeline['phases'])==2 and all(x['returncode']==0 for x in pipeline['phases'])
assert pipeline['preservation']['returncode']==0 and json.loads((delivery/'preservation-command.json').read_bytes())['status']=='PASS'
report=dict(schema='heptakernel.ram-r2-complete-preservation-readback.v1',status='PASS',archive=index['archive'],payload_files=manifest['payload_files'],payload_bytes=manifest['payload_bytes'],parts=len(index['parts']),complete_manifest_gzip_matches_original_tar_manifest=True,all_archive_headers_modes_and_names_replayed=True,exposed_sources_and_copies_match_original_frozen_entries=exposed,qualification_matches_actual_r2_original_reports_and_closed_commands=True,prior_r1_raw_journals_recovered=False,new_subject_calls=0,new_compiler_calls=0,guest_executions=0,finished_utc=datetime.datetime.now(datetime.timezone.utc).isoformat())
(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='exposed_sources_and_copies_match_original_frozen_entries'},sort_keys=True))
