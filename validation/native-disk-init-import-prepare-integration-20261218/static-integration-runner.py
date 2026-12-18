import ast,base64,fcntl,gzip,hashlib,json,os,stat,subprocess,sys,time
from pathlib import Path
CONFIG={'root': '/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-import-prepare-v2', 'script_sha256': '51c81c013a243a87626000d44cbd6e4f458959590e59c415314dcaa514ade5a8', 'source_manifest_sha256': 'c19fd6c1e6530c814d095e54696117ad44025b20e97efce2613ecf50a4cfa101', 'component_sha256': 'e85bcda881247c60c599416c2fbe24bb092c4b3b28831b689c5437f607958aca', 'freeze_sha256': '16958e742abe271a01d066262c26126e63e960a8a59aa8353dfc0394247badd5', 'host_sha256': '15ec21bef42094e176b5ecd68309abee4fc77f910cfb987e4c5e194b89ce6867'}
root=Path(CONFIG['root']).resolve();assert Path.cwd().resolve()==root
assert sys.flags.optimize==0 and __debug__
sha=lambda raw:hashlib.sha256(raw).hexdigest()
for prior in ('build/import97-static-launch-v1','build/import97-integration-static-v1','build/import97-static-launch-v2','build/import97-integration-static-v2'):
    assert not (root/prior).exists(),('Historical static artifacts appeared; inspect without replacement',prior)
launch=root/'build/import97-static-launch-v3'
assert not launch.exists();launch.mkdir(parents=True)
receipt=dict(schema='heptakernel.runtime97-static-launch.v1',status='FAIL',native_executions=0,guest_executions=0,full_runtime_build=False,full_linux_acceptance='HOLD')
receipt['prior_unknown_requests']=[{'attempt': 1, 'retirement': {'audit_recorded': True, 'business_effects_reverted': False, 'created_unix_ms': 1797599393216, 'current_process_quiescence_verified': False, 'directory_identity': {'device': 66306, 'inode': 115888660, 'uid': 1000}, 'fence_bytes': 817, 'fence_sha256': '2770e7df12f7037f18095bed422fab8fd84a33997a1194eab27510adf9927b6a', 'future_original_launch_fenced': True, 'historical_execution_outcome': 'unknown', 'job_dir': '/home/qq/.local/state/hepta-runtime-mac-worker/jobs/1a2893fc672-774e-55d3', 'job_id': '1a2893fc672-774e-55d3', 'launch_lock_identity': {'device': 66306, 'inode': 115888661, 'uid': 1000}, 'old_start_helper_sha256': 'b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec', 'original_request_must_not_be_replayed': True, 'request_digest': '3bf69ac7b9ab95266c15223af68eb90eafc4f8bfd214de49b971338c7c348c45', 'retirement_observed_unix_ms': 1797599393218, 'retirement_publication_confirmed': True, 'reused_retirement': False, 'schema': 'hepta.process-retire-unobserved-result.v1', 'state': 'retired_unobserved', 'unit': 'hepta-runtime-job-1a2893fc672-774e-55d3'}, 'quiescence': {'services': [{'exit_code': 0, 'name': 'hepta-runtime-job-1a2893fc672-774e-55d3', 'observations': [{'exit_code': 0, 'observation_complete': True, 'properties': {'ActiveState': 'inactive', 'Description': 'hepta-runtime-job-1a2893fc672-774e-55d3.service', 'ExecMainStatus': '0', 'InvocationID': '', 'LoadState': 'not-found', 'MainPID': '0', 'Result': 'success', 'SubState': 'dead', 'UnitFileState': ''}, 'properties_truncated': [], 'scope': 'system', 'stderr': '', 'stderr_truncated': False}, {'exit_code': 0, 'observation_complete': True, 'properties': {'ActiveState': 'inactive', 'Description': 'hepta-runtime-job-1a2893fc672-774e-55d3.service', 'ExecMainStatus': '0', 'InvocationID': '', 'LoadState': 'not-found', 'MainPID': '0', 'Result': 'success', 'SubState': 'dead', 'UnitFileState': ''}, 'properties_truncated': [], 'scope': 'user', 'stderr': '', 'stderr_truncated': False}], 'properties': {'LoadState': 'not-found'}, 'resolution': 'not_found', 'resolution_complete': True, 'scope': None, 'stderr': ''}]}}, {'attempt': 2, 'retirement': {'audit_recorded': True, 'business_effects_reverted': False, 'created_unix_ms': 1797599902272, 'current_process_quiescence_verified': False, 'directory_identity': {'device': 66306, 'inode': 115888742, 'uid': 1000}, 'fence_bytes': 817, 'fence_sha256': '9f28cf8113d7ff762f50ab6b7f1cef242c732c0d923a97eb22f690c6126727b4', 'future_original_launch_fenced': True, 'historical_execution_outcome': 'unknown', 'job_dir': '/home/qq/.local/state/hepta-runtime-mac-worker/jobs/1a28949e066-774e-5668', 'job_id': '1a28949e066-774e-5668', 'launch_lock_identity': {'device': 66306, 'inode': 115888743, 'uid': 1000}, 'old_start_helper_sha256': 'b4a01e3fb1f7f24b174948d804dab7857e339900d36f29436e1023750166c2ec', 'original_request_must_not_be_replayed': True, 'request_digest': '70e3f4f29227eef242847e2972c20b3c68c890444cb766ad82eb70a6174c25f5', 'retirement_observed_unix_ms': 1797599902273, 'retirement_publication_confirmed': True, 'reused_retirement': False, 'schema': 'hepta.process-retire-unobserved-result.v1', 'state': 'retired_unobserved', 'unit': 'hepta-runtime-job-1a28949e066-774e-5668'}, 'quiescence': {'services': [{'exit_code': 0, 'name': 'hepta-runtime-job-1a28949e066-774e-5668', 'observations': [{'exit_code': 0, 'observation_complete': True, 'properties': {'ActiveState': 'inactive', 'Description': 'hepta-runtime-job-1a28949e066-774e-5668.service', 'ExecMainStatus': '0', 'InvocationID': '', 'LoadState': 'not-found', 'MainPID': '0', 'Result': 'success', 'SubState': 'dead', 'UnitFileState': ''}, 'properties_truncated': [], 'scope': 'system', 'stderr': '', 'stderr_truncated': False}, {'exit_code': 0, 'observation_complete': True, 'properties': {'ActiveState': 'inactive', 'Description': 'hepta-runtime-job-1a28949e066-774e-5668.service', 'ExecMainStatus': '0', 'InvocationID': '', 'LoadState': 'not-found', 'MainPID': '0', 'Result': 'success', 'SubState': 'dead', 'UnitFileState': ''}, 'properties_truncated': [], 'scope': 'user', 'stderr': '', 'stderr_truncated': False}], 'properties': {'LoadState': 'not-found'}, 'resolution': 'not_found', 'resolution_complete': True, 'scope': None, 'stderr': ''}]}}]
def ident(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
def check_sources(metadata):
    for entry in metadata['files']:
        path=root/entry['path'];assert not path.is_symlink()
        data=path.read_bytes();info=path.stat()
        assert stat.S_ISREG(info.st_mode) and info.st_nlink==1
        assert len(data)==entry['bytes'] and sha(data)==entry['sha256'],entry['path']
        assert hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()==entry['git_blob_sha1']
        assert ('100755' if info.st_mode&stat.S_IXUSR else '100644')==entry['mode']
def check_component(part,freeze):
    assert len(part['source_inputs'])==167 and freeze['source_inputs']==part['source_inputs']
    for name,row in part['source_inputs'].items():
        assert ident(root/name)==row,name
        captured=Path(part['output'])/'inputs'/name
        assert sha(captured.read_bytes())==row['sha256']
try:
    metadata_path=root/'build/runtime97-backend-source-stage/source-metadata.json'
    component_path=root/'build/import-prepare-component/report.json'
    freeze_path=root/'build/import97-source-freeze.json'
    host_path=root/'build/import-prepare-host/report.json'
    originals={metadata_path:CONFIG['source_manifest_sha256'],component_path:CONFIG['component_sha256'],freeze_path:CONFIG['freeze_sha256'],host_path:CONFIG['host_sha256']}
    for path,digest in originals.items():assert ident(path)['sha256']==digest
    metadata=json.loads(metadata_path.read_text());part=json.loads(component_path.read_text());freeze=json.loads(freeze_path.read_text())
    assert freeze['release_required'] is False
    assert len(metadata['files'])==31 and not {row['path'] for row in metadata['files']}&set(part['source_inputs'])
    script=root/'build/import97-static-check-file-v3.py'
    assert not script.is_symlink() and script.is_file()
    script_raw=script.read_bytes();assert sha(script_raw)==CONFIG['script_sha256'];ast.parse(script_raw)
    output=root/'build/import97-integration-static-v3';assert not output.exists()
    with (root/'build/.import97-source.lock').open('a+b') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        check_sources(metadata);check_component(part,freeze)
        assert script.read_bytes()==script_raw
        (launch/'static-check.py').write_bytes(script_raw)
        (launch/'source-metadata.json').write_bytes(metadata_path.read_bytes())
    args=[sys.executable,'-B',str(script),'--component-report',str(component_path),'--component-sha256',CONFIG['component_sha256'],
        '--source-manifest',str(metadata_path),'--source-manifest-sha256',CONFIG['source_manifest_sha256'],
        '--completed96-static-report','/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-device-prepare/build/device96-integration-static-v4/report.json',
        '--output',str(output)]
    started=time.monotonic()
    result=subprocess.run(args,cwd=root,capture_output=True,check=False,timeout=240)
    (launch/'stdout.txt').write_bytes(result.stdout);(launch/'stderr.txt').write_bytes(result.stderr)
    receipt.update(command=args,returncode=result.returncode,elapsed_seconds=round(time.monotonic()-started,3),script=ident(script),
        component_report=ident(component_path),source_manifest=ident(metadata_path),source_input_count=167,source_manifest_count=31,runner=ident(Path(__file__).resolve()),launch_transport='native_file_create_then_argv_no_stdin')
    if (output/'report.json').exists():
        raw=(output/'report.json').read_bytes();report=json.loads(raw)
        receipt['static_report']=ident(output/'report.json')
        receipt['static_status']=report.get('status')
        packed=gzip.compress(raw,mtime=0);assert gzip.decompress(packed)==raw
        encoded=base64.b64encode(packed)
        pieces=[]
        for index,offset in enumerate(range(0,len(encoded),60000),1):
            target=launch/f'report-{index:02d}.b64';target.write_bytes(encoded[offset:offset+60000]);pieces.append(ident(target))
        (launch/'report-transfer.json').write_text(json.dumps(dict(original=receipt['static_report'],encoding='base64(gzip)',parts=pieces),sort_keys=True,indent=2)+'\n')
    with (root/'build/.import97-source.lock').open('a+b') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        check_sources(metadata);check_component(part,freeze)
        for path,digest in originals.items():assert ident(path)['sha256']==digest
    receipt['all_original_sources_unchanged']=True
    assert result.returncode==0,(result.returncode,result.stderr.decode(errors='replace')[-2000:])
    assert receipt['static_status']=='PASS'
    receipt['status']='PASS'
except BaseException as error:
    receipt['error']=repr(error);raise
finally:
    (launch/'receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
print(json.dumps(receipt,sort_keys=True))
