import base64,hashlib,json,os,time
from pathlib import Path

ROOT=Path(__file__).resolve().parent.parent
OUT=ROOT/'reset109'
PREFIX='validation/waitid-admission-fba42e-original-archive/transfer/'
for name in ('pages','responses','checkpoints'):(ROOT/name).mkdir(exist_ok=True)
def ident(path):
    raw=Path(path).read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),git_blob_sha1=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())
def put(path,raw):
    if path.exists():assert path.is_file() and not path.is_symlink() and path.read_bytes()==raw
    else:
        with path.open('xb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    return ident(path)
def put_json(path,value):return put(path,(json.dumps(value,sort_keys=True,indent=2)+'\n').encode())
def read(path):return json.loads(Path(path).read_bytes())
def no_duplicates(pairs):
    value={}
    for key,item in pairs:assert key not in value;value[key]=item
    return value
started=time.monotonic()
manifest=read(ROOT/'transfer-manifest.json');pre=read(ROOT/'page-state-at-github-limit.json')
assert ident(ROOT/'transfer-manifest.json')['git_blob_sha1']=='0aa8d604326cd9e80a42b33ead9182058dd1e49f'
assert ident(ROOT/'page-state-at-github-limit.json')['git_blob_sha1']=='4de17e74e35da9e565c1a234ac565adf7b5906a3'
commit=json.loads(read(OUT/'archive-commit.read-original.json')['original_content'])
ref=json.loads(read(OUT/'archive-ref.read-original.json')['original_content'])
tree=json.loads(read(OUT/'archive-tree.read-original.json')['original_content'])
assert ref['object']['sha']==commit['sha']=='760d98daca4bc916d6972d7c14affd7d35b54f69'
assert commit['tree']['sha']==tree['sha']=='c1f33b956464cb4a322a6711c38f25fdd8b2b571'
assert tree['truncated'] is False
leaves={e['path']:e for e in tree['tree'] if e['type']!='tree'};assert len(leaves)==7839
rows=[];batches=[];prefix_hash=hashlib.sha256()
assert pre['next_page']==60 and len(pre['batches'])==30
for batch in pre['batches']:
    first=batch['first'];count=batch['count'];assert first==len(rows) and count==2
    basename='pages-%05d-%05d'%(first,first+1)
    path=PREFIX+'responses/'+basename+'.json'
    assert leaves[path]['sha']==batch['original_response_blob'] and leaves[path]['mode']=='100644' and leaves[path]['type']=='blob'
    fetched=read(OUT/'git-readbacks'/(basename+'.json'))
    assert not fetched['isError'] and fetched['blob_sha']==batch['original_response_blob']
    raw=fetched['original_content'].encode()
    assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==batch['original_response_blob']
    original=put(ROOT/'responses'/('git-'+basename+'.original-text.txt'),raw)
    original_read=json.loads(raw,object_pairs_hook=no_duplicates)
    assert len(original_read['files'])==2
    for expected,file in zip(manifest['pages'][first:first+2],original_read['files']):
        assert file['path']==expected['file']['path'] and file['size']==expected['file']['bytes']
        assert file['sha256']==expected['file']['sha256'] and file['eof'] is True
        encoded=file['text'].encode('ascii');decoded=base64.b64decode(encoded,validate=True)
        assert len(encoded)==expected['file']['bytes'] and hashlib.sha256(encoded).hexdigest()==expected['file']['sha256']
        assert hashlib.sha1(b'blob '+str(len(encoded)).encode()+b'\0'+encoded).hexdigest()==expected['file']['git_blob_sha1']
        assert len(decoded)==expected['raw_bytes'] and hashlib.sha256(decoded).hexdigest()==expected['raw_sha256']
        assert expected['offset']==len(rows)*48000 and expected['index']==len(rows)
        name='originals.tar.xz.%05d'%expected['index']
        b64=put(ROOT/'pages'/(name+'.b64'),encoded);binary=put(ROOT/'pages'/(name+'.bin'),decoded)
        prefix_hash.update(decoded)
        row=dict(index=expected['index'],offset=expected['offset'],raw_bytes=len(decoded),raw_sha256=expected['raw_sha256'],base64_file=b64,raw_file=binary,
            source_file_version=file['version'],original_response_git_blob=batch['original_response_blob'],original_response_local_file=original,
            original_response_Git_readback_verified=True,git_blob_retained=True,git_branch_reachable=True,local_byte_and_hash_checks_passed=True,
            current_copy_recovered_from_Git_after_executor_reset=True)
        put_json(ROOT/'pages'/(name+'.json'),row);rows.append(row)
    batches.append(dict(first=first,count=2,original_response_blob=batch['original_response_blob'],original_text=original,Git_readback=ident(OUT/'git-readbacks'/(basename+'.json'))))
assert len(rows)==60 and sum(p['raw_bytes'] for p in rows)==2880000
historical=read(ROOT/'historical-local166-status.json')
assert historical['local_verified_pages']==166 and historical['local_verified_raw_bytes']==7968000
reset=dict(observed_previous_prefix_pages=166,observed_previous_prefix_raw_bytes=7968000,
    previous_not_published_response_objects=53,previous_not_published_pages=106,
    old_workspace_and_tmp_files_absent_after_executor_recovery=True,old_unpublished_original_responses_not_currently_available=True,
    historical_status_git_blob='93f9d9326e6ac00a1c7d86bbdb05510ad248fbcd',
    old_native_jobs_restarted=False,old_full_archive_rebuilt=False,
    newly_observed_archive_contents_on_host=False,
    last_observed_read_failure='166-167: two MCP timeouts followed by Internal error; full original local files are unavailable after reset.',
    current_native_job_state_not_inferred_from_transport_errors=True)
state=dict(schema='heptakernel.waitid-archive-local-recovery.v1',status='LOCAL_PREFIX_RESTORED_FROM_GIT_60_AFTER_EXECUTOR_RESET',root=str(ROOT),
    manifest=ident(ROOT/'transfer-manifest.json'),source_archive_identity=manifest['archive'],source_archive_full_blob_uploaded=False,
    total_pages=205,next_page=60,pages_retained_locally=60,raw_bytes_retained=2880000,
    pages_retained_in_remote_Git_blobs=60,pages_reachable_from_branch=60,pages_in_Git_objects_only=0,
    original_responses_retained_locally_pages=60,prior_original_responses_available_in_recorded_Git_blobs=True,
    pages=rows,recovered_Git_batches=batches,local_mode_batches=[],local_mode_failures=[],local_mode_unobserved_reads=[],
    local_mode_attempt_count=61,attempt_counter_basis='Maximum attempt number observed before the executor reset; unavailable old local read records are not reconstructed.',
    pending_local_read=None,prior_read_failures=pre['failures'],executor_reset_history=reset,
    last_published_checkpoint=dict(commit=commit['sha'],tree=tree['sha'],leaf_count=7839,page=60,state_blob='4de17e74e35da9e565c1a234ac565adf7b5906a3'),
    new_native_guest_linux_executions=0,Git_requests_in_restore109=49,full_linux_acceptance='HOLD')
state_id=put_json(ROOT/'recovery-state.json',state)
report=dict(schema='heptakernel.waitid-archive-Git-prefix-restoration.v1',status='PASS_FOR_RESTORED_60_PAGE_PREFIX_ONLY',
    source_commit=commit['sha'],source_tree=tree['sha'],current_local_pages=60,current_local_raw_bytes=2880000,
    current_remote_reachable_pages=60,restored_original_response_objects=30,restored_support_files=14,
    all_original_response_Git_blob_hashes_recomputed=True,all_base64_and_raw_page_hashes_recomputed=True,
    prefix_sha256=prefix_hash.hexdigest(),remaining_pages_to_receive_now=145,archive_total_pages=205,
    full_archive_received=False,full_archive_hash_checked_locally=False,offline_full_archive_replay_performed=False,
    historical_lost_prefix=reset,recovery_state=state_id,
    Git_read_API_calls_in_restore=49,h_read_calls_in_restore=0,new_native_guest_linux_executions=0,
    duration_seconds=time.monotonic()-started,full_linux_acceptance='HOLD')
put_json(OUT/'restoration-report.json',report)
print(json.dumps({k:v for k,v in report.items() if k!='historical_lost_prefix'},sort_keys=True))
