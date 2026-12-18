import ast,base64,fcntl,gzip,hashlib,json,os,stat,subprocess,sys,time
from pathlib import Path
CONFIG={'root': '/home/qq/heptakernel-hia-8fc1-20261218/HeptaKernel-import-prepare-v2', 'script_sha256': '51c81c013a243a87626000d44cbd6e4f458959590e59c415314dcaa514ade5a8', 'source_manifest_sha256': 'c19fd6c1e6530c814d095e54696117ad44025b20e97efce2613ecf50a4cfa101', 'component_sha256': 'e85bcda881247c60c599416c2fbe24bb092c4b3b28831b689c5437f607958aca', 'freeze_sha256': '16958e742abe271a01d066262c26126e63e960a8a59aa8353dfc0394247badd5', 'host_sha256': '15ec21bef42094e176b5ecd68309abee4fc77f910cfb987e4c5e194b89ce6867'}
SCRIPT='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'
root=Path(CONFIG['root']).resolve();assert Path.cwd().resolve()==root
assert sys.flags.optimize==0 and __debug__
sha=lambda raw:hashlib.sha256(raw).hexdigest()
launch=root/'build/import97-static-launch-v1'
assert not launch.exists();launch.mkdir(parents=True)
receipt=dict(schema='heptakernel.runtime97-static-launch.v1',status='FAIL',native_executions=0,guest_executions=0,full_runtime_build=False,full_linux_acceptance='HOLD')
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
    script_raw=gzip.decompress(base64.b64decode(SCRIPT));assert sha(script_raw)==CONFIG['script_sha256'];ast.parse(script_raw)
    script=root/'build/import97-static-check.py'
    output=root/'build/import97-integration-static-v1';assert not output.exists()
    with (root/'build/.import97-source.lock').open('a+b') as lock:
        fcntl.flock(lock.fileno(),fcntl.LOCK_EX|fcntl.LOCK_NB)
        check_sources(metadata);check_component(part,freeze)
        if script.exists():assert script.read_bytes()==script_raw
        else:script.write_bytes(script_raw)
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
        component_report=ident(component_path),source_manifest=ident(metadata_path),source_input_count=167,source_manifest_count=31)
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
