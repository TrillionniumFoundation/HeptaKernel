import hashlib,gzip,io,json,pathlib,stat,tarfile
BASE=pathlib.Path('/workspace/scratch/f5e805a347a4')
ROOT=pathlib.Path('/tmp/heptakernel-f5e805-request-fixed')
OUTPUT=ROOT/'build/default-task-domain-vm-request-second-local-native'
COMMAND=pathlib.Path('/tmp/heptakernel-request-bed2-local-command')
DELIVERY=pathlib.Path('/tmp/heptakernel-request-bed2-delivery')
DELIVERY.mkdir(parents=True,exist_ok=True)
def identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
data=json.loads(pathlib.Path('/tmp/request-bed2-materialization-inputs.json').read_bytes())
new={r['path']:r for r in data['fixed_sources']}
material=json.loads((BASE/'root-transfer/request-local-materialization-fixed-inputs.json').read_bytes())
source=material['source_files'];assert len(source)==198
entries=[]
def add(name,path,expected=None):
 path=pathlib.Path(path);assert path.is_file() and not path.is_symlink()
 raw=path.read_bytes();got=identity(raw)
 if expected: assert all(got[k]==expected[k] for k in ('bytes','sha256','git_blob'))
 entries.append(dict(path=name,local_path=str(path),mode=oct(stat.S_IMODE(path.stat().st_mode)),**got))
for row in source:
 add('source-snapshot/'+row['path'],ROOT/row['path'],new.get(row['path'],row))
for p in sorted(OUTPUT.rglob('*')):
 assert not p.is_symlink()
 if p.is_file():add('native-output/'+str(p.relative_to(OUTPUT)),p)
for p in sorted(COMMAND.iterdir()):
 if p.is_file():add('command/'+p.name,p)
add('materialization/original-inputs.json',BASE/'root-transfer/request-local-materialization-fixed-inputs.json')
add('materialization/runner.py',pathlib.Path('/tmp/run_request_bed2_static.py'))
add('original-producers/paging-compile-bed88c86.zip',BASE/'root-transfer/heptakernel-original-paging-compile-bed88c86.zip',
 dict(bytes=17047422,sha256='0abe3ee2e6aee6694687089d1ddd8635cacaa0017d3c95064109bd9431f9161d',git_blob=identity((BASE/'root-transfer/heptakernel-original-paging-compile-bed88c86.zip').read_bytes())['git_blob']))
assert len({r['path'] for r in entries})==len(entries)
manifest=dict(schema='heptakernel.request-local-static-complete.v1',status='COMPILED_PRESERVED',
 source_candidate='bed2a3866fc2cdb3492c8a151a2f79ae2524f94a',
 original_producer_archive_source='bed88c8669b9febed72872e59d2311e6e5ed2cdc',
 new_producer_bootstraps=0,complete_materialized_source_count=198,required_source_inputs=192,
 file_count=len(entries),payload_bytes=sum(r['bytes'] for r in entries),
 files=[{k:v for k,v in r.items() if k!='local_path'} for r in entries],
 complete_original_inputs_and_all_partial_outputs_retained=True,
 final_native_report_status='COMPILED',total_subject_object_compiles=24,original_native_gate_calls=5,subject_entry_calls=0,guest_entries=0,
 all_complete_11_export_stack_results_retained=True)
mb=(json.dumps(manifest,indent=2,sort_keys=True)+'\n').encode()
archive=pathlib.Path('/tmp/heptakernel-request-bed2-complete-static.tar.xz')
with tarfile.open(archive,'w:xz',preset=6) as tar:
 for row in entries:
  raw=pathlib.Path(row['local_path']).read_bytes();assert identity(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')}
  info=tarfile.TarInfo(row['path']);info.size=len(raw);info.mode=int(row['mode'],8);info.mtime=0;tar.addfile(info,io.BytesIO(raw))
 info=tarfile.TarInfo('MANIFEST.json');info.size=len(mb);info.mode=0o644;tar.addfile(info,io.BytesIO(mb))
expected={r['path']:r for r in entries};count=0;total=0
with tarfile.open(archive,'r:xz') as tar:
 for m in tar:
  assert m.isfile();raw=tar.extractfile(m).read()
  if m.name=='MANIFEST.json':assert raw==mb
  else:
   row=expected.pop(m.name);assert identity(raw)=={k:row[k] for k in ('bytes','sha256','git_blob')};assert m.mode==int(row['mode'],8);count+=1;total+=len(raw)
assert not expected and count==len(entries) and total==manifest['payload_bytes']
parts=DELIVERY/'parts';parts.mkdir()
raw_archive=archive.read_bytes();archive_id=identity(raw_archive);part_rows=[]
for i,offset in enumerate(range(0,len(raw_archive),524288)):
 raw=raw_archive[offset:offset+524288];name='original-static.part-%04d.bin'%i;p=parts/name;p.write_bytes(raw)
 part_rows.append(dict(index=i,path='parts/'+name,**identity(raw)))
assert b''.join((DELIVERY/r['path']).read_bytes() for r in part_rows)==raw_archive
index=dict(schema='heptakernel.ordered-complete-archive-parts.v1',archive=archive_id,part_count=len(part_rows),parts=part_rows,
 source_candidate=manifest['source_candidate'],original_payload_files=count,original_payload_bytes=total,
 complete_tar_readback_verified=True,complete_ordered_part_reassembly_verified=True)
(parts/'index.json').write_text(json.dumps(index,indent=2,sort_keys=True)+'\n')
(DELIVERY/'complete-manifest.json.gz').write_bytes(gzip.compress(mb,mtime=0))
for name in ('command.json','stdout.txt','stderr.txt','materialization-overlay.json','native-report.json','standalone-stack.json','root-static-reread.json'):
 (DELIVERY/name).write_bytes((COMMAND/name).read_bytes())
files=[]
for p in sorted(DELIVERY.rglob('*')):
 if p.is_file():files.append(dict(path=str(p.relative_to(DELIVERY)),local_path=str(p),**identity(p.read_bytes())))
result=dict(archive=index,file_count=len(files),total_bytes=sum(r['bytes'] for r in files),files=files)
pathlib.Path('/tmp/request-bed2-complete-delivery.json').write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
print(json.dumps(dict(archive=archive_id,part_count=len(part_rows),payload_files=count,payload_bytes=total,delivery_files=len(files),delivery_bytes=result['total_bytes']),sort_keys=True),flush=True)
