#!/usr/bin/env python3
"""Independent retained-evidence review; no compiler, subprocess or guest execution."""
from pathlib import Path, PurePosixPath
import collections, hashlib, json, os, stat, tarfile
BASE=Path('/workspace/scratch/6caa50edc224/ext2-dir-fd-owner-ci-r1')
OUT=BASE/'root-review'
sha=lambda b:hashlib.sha256(b).hexdigest()
def identity(b):return dict(bytes=len(b),sha256=sha(b))
def read_json(p):return json.loads(Path(p).read_bytes())
def check_record(row):
    p=Path(row['path']); b=p.read_bytes()
    assert identity(b)=={k:row[k] for k in ('bytes','sha256')},str(p)
    return b
archive=BASE/'packet/raw-evidence.tar.xz'
assert identity(archive.read_bytes())==dict(bytes=760292,sha256='d4f48f9891a31d67c3804ff71955acebefb853cc72996f57ece768c12d83d486')
payload_bytes=0
with tarfile.open(archive,'r:xz') as tf:
    ms=tf.getmembers(); assert len(ms)==672 and len({m.name for m in ms})==672
    manifest=json.load(tf.extractfile('manifest.json'))
    rows={r['path']:r for r in manifest['members']}
    assert len(rows)==len(manifest['members'])==671
    assert {m.name for m in ms}=={'manifest.json'}|{'payload/'+p for p in rows}
    kinds=collections.Counter()
    for m in ms:
        pp=PurePosixPath(m.name)
        assert not pp.is_absolute() and '..' not in pp.parts and str(pp)==m.name
        if m.name=='manifest.json':
            assert m.isfile(); continue
        rel=m.name[len('payload/'):]; row=rows[rel]; p=BASE/rel
        assert m.mode==row['mode']==stat.S_IMODE(p.lstat().st_mode),rel
        kinds[row['kind']]+=1
        if row['kind']=='file':
            assert m.isfile() and p.is_file() and not p.is_symlink()
            b=tf.extractfile(m).read()
            assert identity(b)=={k:row[k] for k in ('bytes','sha256')},rel
            assert b==p.read_bytes();payload_bytes+=len(b)
        elif row['kind']=='directory':
            assert m.isdir() and p.is_dir() and not p.is_symlink()
        else:
            assert row['kind']=='symlink' and m.issym() and p.is_symlink()
            assert m.linkname==row['target']==os.readlink(p)
            assert not PurePosixPath(m.linkname).is_absolute()
            assert p.resolve().is_relative_to(BASE.resolve()),rel
assert kinds['symlink']==2
native_source_binding=read_json(OUT/'current-source-binding.json')
assert native_source_binding['status']=='PASS' and native_source_binding['tree_truncated'] is False
assert native_source_binding['published_source_count']==83
git_rows={r['path']:r for r in native_source_binding['sources']}
old=read_json(BASE/'packet/source-commit-readback.json')
assert old['status']=='PASS' and old['published_source_files']==83
assert len(old['checks'])==84 and all(r['full_bytes_equal'] for r in old['checks'])
snapshot=read_json(BASE/'offline-check-r1/source-snapshot.json')
assert len(snapshot['sources'])==84
for rel,row in snapshot['sources'].items():
    b=check_record(row)
    assert b==(BASE/'HeptaKernel/build/ext2-dirfd-ci/source'/rel).read_bytes()
    blob=hashlib.sha1(b'blob '+str(len(b)).encode()+b'\0'+b).hexdigest()
    expected=next(r for r in old['checks'] if r['path']==rel)
    assert blob==expected['git_blob_sha'],rel
    assert len(b)==expected['bytes'] and sha(b)==expected['sha256']
    if rel!='.github/workflows/native-ext2-dir-fd-owner.yml':
        assert blob==git_rows[rel]['sha'] and len(b)==git_rows[rel]['size']
workflow=(BASE/'HeptaKernel/.github/workflows/native-ext2-dir-fd-owner.yml').read_bytes()
assert identity(workflow)==dict(bytes=23415,sha256='b466a4497534c0fe024d3cd9320bc1fb5b402ca6c6603d94e8eeb9c7043ab545')
final=read_json(BASE/'offline-check-r1/report.json')
ready=read_json(BASE/'packet/report.json')
assert final['status']=='PASS' and ready['status']=='READY'
assert len(final['checks'])==final['check_count']==8 and all(c['status']=='PASS' for c in final['checks'])
assert ready['offline_checks']==final['checks'] and ready['complete_source_inputs']==84
assert ready['source_commit']==native_source_binding['source_head']
assert ready['actual_native_gate_calls']==0
for report in (final,ready):
    assert check_record(report['workflow'])==workflow
    assert report['hosted_workflow_executed'] is False
    assert report['actual_hia_compiler_processes']==report['actual_native_owner_calls']==report['actual_guest_executions']==0
assert check_record(ready['original_offline_report'])==(BASE/'offline-check-r1/report.json').read_bytes()
assert check_record(ready['source_commit_readback'])==(BASE/'packet/source-commit-readback.json').read_bytes()
commands={}
for result_path in sorted((BASE/'offline-check-r1/commands').glob('*/result.json')):
    result=read_json(result_path); cmd=read_json(result_path.with_name('command.json'))
    for key in ('argv','cwd','started_unix','stdin_sha256'):assert cmd[key]==result[key]
    check_record(result['stdout']);check_record(result['stderr'])
    assert result['seconds']>=0
    commands[result_path.parent.name]=result['exit_code']
assert len(commands)==final['child_command_records']==21
for n in range(13):assert commands['shell-syntax-'+str(n)]==0
expected={'actual-stage-success':0,'actual-stage-failure':7,'actual-stage-timeout':124,
'source-readback-valid':0,'source-readback-changed-source':1,'source-readback-changed-receipt':1,
'archive-valid':0,'archive-unsafe-link':1}
assert {k:commands[k] for k in expected}==expected
stages=[]
for name,code in [('success',0),('failure',7),('timeout',124)]:
    p=BASE/'offline-check-r1/stage-controls/build/ext2-dirfd-ci/logs'/name
    status=read_json(p/'status.json');cmd=read_json(p/'command.json')
    assert status['name']==name and status['timeout_wrapper_exit_code']==code
    assert status['argv']==cmd['argv'] and status['cwd']==cmd['cwd']
    assert status['status']==('PASS' if code==0 else 'FAIL')
    out=check_record(status['stdout']);err=check_record(status['stderr'])
    if name=='success':assert out==b'ACTUAL_OK\n' and err==b'ACTUAL_ERR\n'
    if name=='timeout':
        assert out==b'PARTIAL_TIMEOUT\n' and b'KeyboardInterrupt' in err
        assert status['timeout_seconds']==1
    stages.append(dict(name=name,actual_original_wrapper_exit_code=code,stdout_bytes=len(out),stderr_bytes=len(err)))
assert sha(archive.read_bytes())=='d4f48f9891a31d67c3804ff71955acebefb853cc72996f57ece768c12d83d486'
report=dict(schema='heptakernel.ext2-dir-fd-owner-ci-root-review.v1',status='PASS',
 archive=dict(**identity(archive.read_bytes()),members=672,payload_bytes=payload_bytes,kinds=dict(kinds)),
 complete_archive_bytes_modes_links_and_inventory_checked=True,
 published_source_binding=dict(head=native_source_binding['source_head'],tree=native_source_binding['tree'],sources=83),
 source_and_captured_copies_checked=84,workflow=identity(workflow),
 original_offline_cohorts=[dict(status='PASS',passed=8,failed=0)],
 original_child_command_records_checked=21,original_stage_programs=stages,
 original_negative_controls_preserved=True,hosted_workflow_executed=False,
 root_new_compiler_invocations=0,root_new_native_calls=0,root_new_guest_executions=0,
 default_runtime_integrated=False,full_linux_acceptance='HOLD',
 driver=identity(Path(__file__).read_bytes()))
raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
(OUT/'root-review.json').write_bytes(raw)
print(json.dumps(dict(status='PASS',report=str(OUT/'root-review.json'),**identity(raw),members=672,inputs=84,commands=21)))
