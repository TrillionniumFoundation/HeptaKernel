import base64,gzip,hashlib,json,os,stat,sys,time,traceback
from pathlib import Path
TASK=Path(__file__).resolve().parent
CONFIG=json.loads((TASK/'config.json').read_bytes())
def meta(path):
    s=Path(path).lstat()
    assert stat.S_ISREG(s.st_mode)
    return (s.st_dev,s.st_ino,s.st_mode,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns,s.st_nlink)
def identity(path):
    path=Path(path);before=meta(path);size=before[5];sha=hashlib.sha256();git=hashlib.sha1(b'blob '+str(size).encode()+b'\0');count=0
    with path.open('rb') as f:
        for data in iter(lambda:f.read(1048576),b''):sha.update(data);git.update(data);count+=len(data)
    assert count==size and meta(path)==before
    return dict(path=str(path),bytes=size,sha256=sha.hexdigest(),git_blob_sha1=git.hexdigest())
def save(path,value):
    with Path(path).open('x') as f:json.dump(value,f,indent=2,sort_keys=True);f.write('\n')
def compress(source,target,expected):
    source=Path(source);before=identity(source)
    assert all(before[key]==value for key,value in expected.items() if key!='path')
    with source.open('rb') as src,Path(target).open('xb') as out:
        with gzip.GzipFile(filename='',mode='wb',fileobj=out,compresslevel=9,mtime=0) as dst:
            for data in iter(lambda:src.read(1048576),b''):dst.write(data)
    sha=hashlib.sha256();git=hashlib.sha1(b'blob '+str(before['bytes']).encode()+b'\0');total=0
    with gzip.open(target,'rb') as src:
        for data in iter(lambda:src.read(1048576),b''):sha.update(data);git.update(data);total+=len(data)
    assert (total,sha.hexdigest(),git.hexdigest())==(before['bytes'],before['sha256'],before['git_blob_sha1'])
    assert identity(source)==before
    return dict(encoding='gzip',original=before,identity=identity(target),complete_raw_bytes_reopened=True)
started=time.monotonic();report=dict(schema='heptakernel.completed106-original-archive-transfer.v1',status='FAILED',
 archive_job=CONFIG['archive_job'],new_native_executions=0,new_guest_executions=0,new_linux_executions=0,
 original_reports_reencoded=False,original_files_modified=False)
try:
    assert str(TASK)==CONFIG['task'] and sys.executable=='/usr/bin/python3.12'
    assert identity(sys.executable)['sha256']==CONFIG['python_sha256']
    origin=Path(CONFIG['archive_task']);output=Path(CONFIG['archive_output'])
    execution=json.loads((origin/'archive-execution-report.json').read_bytes())
    archive_report=json.loads((output/'report.json').read_bytes())
    assert execution['status']==archive_report['status']=='PASS' and execution['archive']==archive_report
    assert archive_report['archive_identity']==CONFIG['archive_identity']
    assert archive_report['index_identity']==CONFIG['index_identity']
    raw=identity(CONFIG['archive_identity']['path']);assert raw==CONFIG['archive_identity']
    artifacts={'originals.tar.xz':dict(encoding='original',identity=raw)}
    artifacts['index.json.gz']=compress(output/'index.json',TASK/'index.json.gz',CONFIG['index_identity'])
    pages=TASK/'pages';pages.mkdir()
    for label,item in artifacts.items():
        path=Path(item['identity']['path']);before=meta(path);offset=0;item['pages']=[]
        with path.open('rb') as f:
            for number,data in enumerate(iter(lambda:f.read(CONFIG['raw_page_bytes']),b'')):
                target=pages/(label+'.'+str(number).zfill(5)+'.b64');encoded=base64.b64encode(data)
                assert len(encoded)<=64000
                with target.open('xb') as out:out.write(encoded)
                item['pages'].append(dict(path=str(target),offset=offset,bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),base64_identity=identity(target)))
                offset+=len(data)
        assert offset==item['identity']['bytes'] and meta(path)==before and identity(path)==item['identity']
    manifest=dict(schema='heptakernel.completed106-original-archive-page-manifest.v1',status='READY',
        raw_page_bytes=CONFIG['raw_page_bytes'],artifacts=artifacts,original_archive_report=identity(output/'report.json'),
        original_archive_execution=identity(origin/'archive-execution-report.json'))
    save(TASK/'transfer-manifest.json',manifest)
    compressed=compress(TASK/'transfer-manifest.json',TASK/'transfer-manifest.json.gz',identity(TASK/'transfer-manifest.json'))
    report.update(status='READY',manifest=identity(TASK/'transfer-manifest.json'),manifest_gzip=compressed,
        artifacts={key:{k:v for k,v in value.items() if k!='pages'}|{'page_count':len(value['pages'])} for key,value in artifacts.items()},
        total_raw_transport_bytes=sum(value['identity']['bytes'] for value in artifacts.values()),
        page_count=sum(len(value['pages']) for value in artifacts.values()),archive_status_preserved='PASS')
except BaseException as error:
    report.update(error_type=type(error).__name__,error=str(error),traceback=traceback.format_exc());traceback.print_exc();raise
finally:
    report['duration_seconds']=time.monotonic()-started;save(TASK/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','error','page_count','total_raw_transport_bytes','duration_seconds') if key in report},sort_keys=True),flush=True)
