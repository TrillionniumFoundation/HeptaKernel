#!/usr/bin/env python3
"""Reassemble the exact original GitHub ZIP and audit saved bytes without execution."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('CI capsule restoration requires assertions')

RUN=52979265949
HEAD='720d6eb289ea849cfc81662872a4f38808deb84d'
ZIP_BYTES=38925861
ZIP_SHA='7e1d34ad2966195a4956a9a7fecb66b41e3adc877a801804fae9971b16aca692'


def read_checked(root,row):
    name=PurePosixPath(row['path'])
    if name.is_absolute() or str(name)!=row['path'] or any(p in ('.','..') for p in name.parts):
        raise ValueError('Unsafe capsule member path')
    path=root/row['path']
    if not stat.S_ISREG(path.lstat().st_mode) or path.resolve()!=path:
        raise ValueError('Capsule input is not a direct regular file')
    raw=path.read_bytes()
    if len(raw)!=row['bytes'] or hashlib.sha256(raw).hexdigest()!=row['sha256']:
        raise ValueError('Capsule member bytes differ: '+row['path'])
    git=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    if git!=row['git_sha1']:
        raise ValueError('Capsule Git blob identity differs: '+row['path'])
    return raw


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capsule-dir',type=Path,default=Path(__file__).resolve().parent)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();root=args.capsule_dir.resolve(strict=True);output=args.output.resolve()
    capsule=json.loads((root/'capsule.json').read_bytes())
    if capsule['schema']!='heptakernel.linux-atomic64-core-ci-capsule.v1' or capsule['run_id']!=RUN or capsule['head_sha']!=HEAD:
        raise ValueError('Unexpected capsule identity')
    if capsule['original_zip']['bytes']!=ZIP_BYTES or capsule['original_zip']['sha256']!=ZIP_SHA:
        raise ValueError('Original GitHub ZIP pin differs')
    if output.exists() or output.is_relative_to(root):
        raise ValueError('Output must be new and outside the capsule')
    records=capsule['files'];names=[row['path'] for row in records]
    if len(set(names))!=len(names):raise ValueError('Duplicate capsule record')
    for row in records:read_checked(root,row)
    parts=capsule['parts']
    if [row['number'] for row in parts]!=list(range(len(parts))):
        raise ValueError('Parts are not consecutive')
    if [row['path'] for row in parts]!=['parts/artifact.zip.part'+str(i).zfill(4) for i in range(len(parts))]:
        raise ValueError('Unexpected part names')
    file_map={row['path']:row for row in records}
    if any(any(part[k]!=file_map[part['path']][k] for k in ('bytes','sha256','git_sha1')) for part in parts):
        raise ValueError('Part/file records disagree')
    output.mkdir(mode=0o700,parents=True,exist_ok=False)
    archive=output/'artifact.zip';sha=hashlib.sha256();size=0
    with archive.open('xb') as sink:
        for part in parts:
            raw=read_checked(root,part);sink.write(raw);sha.update(raw);size+=len(raw)
    if size!=ZIP_BYTES or sha.hexdigest()!=ZIP_SHA:raise ValueError('Reassembled ZIP differs')
    with archive.open('rb') as stream:
        if hashlib.file_digest(stream,'sha256').hexdigest()!=ZIP_SHA:raise ValueError('ZIP readback differs')
    argv=[sys.executable,'-I','-S','-B',str(root/'audit_ci_archive_v1.py'),
          '--zip',str(archive),'--run',str(root/'run.json'),'--job',str(root/'job.json'),
          '--artifact',str(root/'artifact.json'),'--output',str(output/'audit')]
    (output/'audit.argv.json').write_text(json.dumps(argv)+'\n')
    result=subprocess.run(argv,capture_output=True,timeout=180)
    for name in ('stdout','stderr'):(output/('audit.'+name)).write_bytes(getattr(result,name))
    (output/'audit.exitcode').write_text(str(result.returncode)+'\n')
    result.check_returncode()
    audit=json.loads((output/'audit/report.json').read_bytes())
    if audit['status']!='PASS' or audit['archived_programs_executed'] is not False:
        raise ValueError('Archive audit did not pass')
    replay_argv=[sys.executable,'-I','-S','-B',str(root/'replay_saved_atomic64_core_v1.py'),
        '--audit',str(output/'audit/report.json'),'--output',str(output/'replay')]
    (output/'replay.argv.json').write_text(json.dumps(replay_argv)+'\n')
    replay_result=subprocess.run(replay_argv,capture_output=True,timeout=180)
    for name in ('stdout','stderr'):(output/('replay.'+name)).write_bytes(getattr(replay_result,name))
    (output/'replay.exitcode').write_text(str(replay_result.returncode)+'\n')
    replay_result.check_returncode()
    replay=json.loads((output/'replay/report.json').read_bytes())
    if (replay['schema']!='heptakernel.atomic64-core-saved-ci-replay.v1' or replay['status']!='PASS'
        or replay['new_native_subject_calls']!=0 or replay['new_reference_c_calls']!=0
        or replay['observed_subject_calls']!=capsule['observed_core_hia_calls']
        or replay['observed_reference_calls']!=capsule['observed_core_original_c_calls']):
        raise ValueError('Saved original atomic64 core raw-record replay did not pass')
    if [row['status'] for row in replay['variants']]!=['PASS','CONTROL_REJECTED_PASS','CONTROL_REJECTED_PASS'] or replay['optimization_refusals']!=6:
        raise ValueError('Saved original core controls did not pass')
    for row in records:read_checked(root,row)
    report=dict(schema='heptakernel.linux-atomic64-core-ci-capsule-restoration.v1',status='PASS',
        run_id=RUN,head_sha=HEAD,original_zip_bytes=size,original_zip_sha256=sha.hexdigest(),
        capsule_files_read_back=len(records),parts=len(parts),archive_members=audit['members'],
        archived_native_programs_executed=False,original_pure_decoder_invoked=True,
        observed_core_hia_calls=replay['observed_subject_calls'],
        observed_core_original_c_calls=replay['observed_reference_calls'],
        new_hia_compiler_invocations=0,new_c_compiler_invocations=0,new_native_subject_calls=0,
        new_guest_executions=0,full_linux_acceptance='HOLD')
    (output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))


if __name__=='__main__':main()
