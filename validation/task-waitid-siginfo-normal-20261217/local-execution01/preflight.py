#!/usr/bin/env python3
"""Bind the fresh local source copy to the original locked compiler files."""
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import sys
import traceback

BASE=Path(__file__).resolve().parent
ROOT=BASE/'source'
TOOLCHAIN=BASE.parent/'local-toolchain113/ci-restored'

def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+bytes([0])+raw).hexdigest())

report=dict(schema='heptakernel.local-formatter-preflight.v1',status='FAIL',
 source_commit='f2a2ea741c1fc3ddc97ec0345dc35a5eb216203c',
 source_tree='9c536631ac9ab8ec3940e6e9ddcb92e52e55e6f2',
 compiler_origin_artifact_id=17207530102,compiler_origin_run_id=50247011571,
 compiler_origin_source_commit='4a215107d1fd2cc458d864a3e51d128de96087a1',
 compiler_executions=0,native_entries=0,Linux_wait_syscalls=0,guest_executions=0,
 previous_desktop_reference105_state='UNKNOWN_UNCHANGED',full_linux_acceptance='HOLD')
try:
    assert sys.version_info[:2]==(3,12) and sys.implementation.name=='cpython'
    assert __debug__ and not sys.flags.optimize and sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode
    assert sys.platform=='linux' and platform.machine()=='x86_64'
    assert not any(key.startswith('HEPTA_HIA_') for key in os.environ)
    report['python']=dict(version=sys.version,executable=identity(sys.executable))
    report['uname']=list(os.uname())
    report['host_tools']={name:identity(shutil.which(name)) for name in ('gcc','ld','objdump','make','bwrap')}
    manifest=json.loads((BASE/'source-hydration-manifest.json').read_bytes())
    sources={}
    for row in manifest:
        assert row['retrieval']!='PENDING'
        actual=identity(ROOT/row['path'])
        assert (actual['bytes'],actual['sha256'],actual['git_blob'])==(row['bytes'],row['sha256'],row['git_blob']),row['path']
        sources[row['path']]=actual
    report['complete_source_superset']=sources
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    import task_waitid_siginfo_normal_build_support as native
    assert Path(native.__file__).resolve()==ROOT/'tests/task_waitid_siginfo_normal_build_support.py'
    binding=native.source_binding()
    paths=native.source_paths()
    assert len(paths)==len(set(paths))
    declared={str(p.relative_to(ROOT)):identity(p) for p in paths}
    assert set(declared)<=set(sources)
    assert all(declared[name]==sources[name] for name in declared)
    core=TOOLCHAIN/'core-compiler/native-compiler'
    directory=TOOLCHAIN/'link-disjoint-compiler'
    core_lock=json.loads((ROOT/'compatibility/hia-toolchain-lock.json').read_bytes())
    assert identity(core)['sha256']==core_lock['compiler_sha256']
    qualification=native.disjoint.validate_compiler(directory)
    report.update(status='SOURCE_AND_ORIGINAL_COMPILER_STATIC_BINDING_PASS',
        source_binding=binding,actual_declared_dependency_count=len(declared),declared_sources=declared,
        core_compiler=identity(core),disjoint_compiler=identity(directory/'compiler-rebuilt-2'),
        original_disjoint_report=identity(directory/'report.json'),compiler_qualification=qualification,
        original_project_validator_used_unchanged=True,original_report_bytes_not_rebased=True,
        all_source_superset_bytes_unchanged=all(identity(ROOT/name)==row for name,row in sources.items()))
    assert report['all_source_superset_bytes_unchanged']
except BaseException as error:
    report.update(error=repr(error),traceback=traceback.format_exc())
finally:
    (BASE/'preflight-original.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=report['status'],report=identity(BASE/'preflight-original.json'),
        actual_declared_dependency_count=report.get('actual_declared_dependency_count'),
        compiler_executions=0,native_entries=0,error=report.get('error')),sort_keys=True))
raise SystemExit(0 if report['status']=='SOURCE_AND_ORIGINAL_COMPILER_STATIC_BINDING_PASS' else 1)
