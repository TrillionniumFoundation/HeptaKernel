from pathlib import Path,PurePosixPath
from functools import lru_cache
import collections,hashlib,json,lzma,stat,struct,sys,tarfile,time
P=Path(__file__).resolve().parent
ROOT=P/'HeptaKernel'
PUB=ROOT/'validation/native-ext2-dir-linear-20261222'
RAW=P/'ai395-raw-evidence-r1/payload'
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_linear_reference as ref
import ext2_dir_linear_support as sup
import test_ext2_dir_snapshot as model
import test_ext2_dir_linear as runner
sha=lambda b:hashlib.sha256(b).hexdigest()
def ident(p):
 b=p.read_bytes();return dict(path=str(p),bytes=len(b),sha256=sha(b))
started=time.monotonic()
packet=json.loads((P/'candidate-native-files.json').read_bytes())
for row in packet['files']:
 raw=(ROOT/row['path']).read_bytes()
 assert len(raw)==row['bytes'] and sha(raw)==row['sha256']
 assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==row['git_blob']
manifest_raw=(PUB/'manifest.json').read_bytes()
manifest=json.loads(manifest_raw);expected={x['path']:x for x in manifest['files']}
assert len(expected)==len(manifest['files'])==3208
with tarfile.open(PUB/'raw-evidence.tar.xz','r:xz') as t:
 members=t.getmembers();assert len(members)==len({m.name for m in members})==3209
 payload=[m for m in members if m.name.startswith('payload/')]
 assert {m.name[8:] for m in payload}==set(expected)
 total=0
 for m in members:
  name=PurePosixPath(m.name);assert m.isfile() and not name.is_absolute() and '..' not in name.parts
  raw=t.extractfile(m).read();assert len(raw)==m.size
  if m.name.startswith('payload/'):
   row=expected[m.name[8:]]
   assert len(raw)==row['bytes'] and sha(raw)==row['sha256'] and stat.S_IMODE(m.mode)==row['mode']
   local=RAW/m.name[8:];assert local.read_bytes()==raw
   total+=len(raw)
  else:assert raw==manifest_raw
 assert total==manifest['payload_bytes']==12862633
native=RAW/'campaign-r1/native';saved=RAW/'campaign-r1/saved'
nr=json.loads((native/'report.json').read_bytes());sr=json.loads((saved/'report.json').read_bytes())
for report in [nr,sr]:
 assert report['status']=='PASS' and report['actual_native_gate_calls']==6
 assert [report[k+'_calls_completed'] for k in ['linear','snapshot','emitter','control']]==[40,107,673,3]
 assert report['actual_guest_executions']==report['new_linux_ext2_mount_or_syscall_calls']==0
 assert not report['default_runtime_integrated']
assert [nr['actual_'+k+'_compilations'] for k in ['linear','snapshot','emitter','control','gate']]==[2,2,2,6,1]
assert all(sr['actual_'+k+'_compilations']==0 for k in ['linear','snapshot','emitter','control','gate'])
nb=(native/'native-cases.jsonl.xz').read_bytes();sb=(saved/'native-cases.jsonl.xz').read_bytes();assert nb==sb
rows=[json.loads(x) for x in lzma.decompress(nb).splitlines()];assert len(rows)==823
@lru_cache(maxsize=32)
def get_raw(file,compressed_bytes,compressed_sha,raw_bytes,digest):
 b=(native/file).read_bytes();assert len(b)==compressed_bytes and sha(b)==compressed_sha
 raw=lzma.decompress(b);assert len(raw)==raw_bytes and sha(raw)==digest
 assert file=='buffers/'+digest+'.xz'
 return raw
def get(row):
 return get_raw(row['file'],row['compressed_bytes'],row['compressed_sha256'],row['bytes'],row['sha256'])
linear={};snapshots={};counters=collections.Counter()
for row in rows:
 target=row['target'];counters[target]+=1
 assert row['input_unchanged'] and all(x['canaries_unchanged'] and x['complete_mapping_matches'] and x['exact_logical_end_has_prot_none_page'] for x in row['guarded_memory'])
 first,request,before=get(row['first']),get(row['request']),get(row['before'])
 actual=(row['actual_return'],get(row['request_after']),get(row['output_after']))
 recorded=(row['expected_return'],get(row['expected_request']),get(row['expected_output']))
 assert (actual==recorded)==row['expected_to_match']==row['whole_buffer_oracle_matches']
 if target=='linear':
  assert row['request_unchanged'] and actual[1]==request
  linear[row['ordinal']]=row
 elif target=='snapshot':
  parent=linear[row['parents']['linear_ordinal']]
  assert first==get(parent['output_after'])[:parent['actual_return']]
  assert recorded==model.oracle(first,request,before)
  snapshots[row['ordinal']]=row
 elif target=='emitter':
  parent=snapshots[row['parents']['snapshot_ordinal']]
  assert first==get(parent['output_after'])[:parent['actual_return']*4128]
  selected=model.selected_rows(get(parent['first']),get(parent['request']),parent['actual_return'])
  assert recorded==model.direct_dirent_oracle(selected,request,before)
 else:
  assert target.startswith('control:') and not row['expected_to_match']
def compare_linear(row,case):
 assert row['name']==case['name']
 assert get(row['first'])==case['image'] and get(row['request'])==case['request'] and get(row['before'])==case['output']
 assert row['expected_return']==case['expected_return'] and get(row['expected_output'])==case['expected_output']
cases=list(ref.synthetic_cases());assert len(cases)==33
for i,case in enumerate(cases,1):compare_linear(linear[i],case)
fixtures,fixture_check=sup.image_reference()
for i,fixture in enumerate(fixtures,34):
 before=model.poison(len(fixture['directory'])+31)
 compare_linear(linear[i],dict(name=fixture['name'],image=fixture['image'],request=struct.pack('<Q',fixture['inode']),output=before,expected_return=len(fixture['directory']),expected_output=fixture['directory']+before[len(fixture['directory']):]))
compare_linear(linear[40],runner.malformed_record_case())
for name,case in runner.control_cases().items():
 row=next(r for r in rows if r['target']=='control:'+name)
 compare_linear(row,case)
composed=collections.defaultdict(list)
for row in rows:
 if row['target']=='emitter' and 0<row['actual_return']<(1<<63):
  composed[row['parents']['linear_ordinal']].extend(model.parse_dirents(get(row['output_after']),row['actual_return']))
plans=[(1,1024,32,1)]
plans += [(i,f['metadata']['block_bytes'],f['metadata']['inode_count'],int(f['metadata']['has_filetype'])) for i,f in enumerate(fixtures,34)]
count=0
for ordinal,block,inodes,feature in plans:
 parent=linear[ordinal];data=get(parent['expected_output'])[:parent['expected_return']]
 live=[r for r in model.parse_directory(data,block,inodes) if r['inode']]
 wanted=[dict(inode=r['inode'],name=model.encoded(r['name']),dtype=model.dtype(r['raw_type'],feature),cookie=live[i+1]['offset'] if i+1<len(live) else len(data)) for i,r in enumerate(live)]
 assert composed[ordinal]==wanted
 count+=len(wanted)
assert count==1275 and set(composed)=={1,34,35,36,37,38,39}
source_rows=[]
for path in sup.source_paths():
 archived=RAW/'HeptaKernel'/path.relative_to(ROOT)
 assert path.read_bytes()==archived.read_bytes()
 source_rows.append(ident(path))
assert len(source_rows)==45
report=dict(schema='heptakernel.ext2-dir-linear-root-review.v1',status='PASS',
 candidate_files_rechecked=len(packet['files']),archive=ident(PUB/'raw-evidence.tar.xz'),
 archive_members_rechecked=3209,payload_files_rechecked=3208,payload_bytes_rechecked=12862633,
 all_member_bytes_modes_and_inventory_match=True,all_restored_payload_files_match=True,
 source_inputs_complete_reread=45,source_inputs=source_rows,
 native_report=ident(native/'report.json'),saved_report=ident(saved/'report.json'),
 native_and_saved_journals_byte_identical=True,journal_rows_per_round=823,
 independent_current_synthetic_cases=33,independent_real_directory_payloads=6,
 downstream_malformed_record_refusal_rechecked=True,
 all_107_snapshot_rows_recomputed=True,all_673_emitter_rows_recomputed=True,
 actual_downstream_input_parent_bytes_verified=True,complete_composed_live_records=1275,
 maximum_directory_live_records=1026,real_directory_live_records=249,
 all_3_compiled_control_discrepancies_rechecked=True,
 reviewed_actual_counts_per_round=dict(linear=40,snapshot=107,emitter=673,controls=3,gate=6),
 reviewed_original_new_compiler_invocations=13,
 reviewer_native_calls=0,reviewer_compiler_invocations=0,reviewer_guest_executions=0,
 default_runtime_integrated=False,full_linux_acceptance='HOLD',seconds=time.monotonic()-started)
out=PUB/'root-review.json';out.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps({k:v for k,v in report.items() if k!='source_inputs'},sort_keys=True))


