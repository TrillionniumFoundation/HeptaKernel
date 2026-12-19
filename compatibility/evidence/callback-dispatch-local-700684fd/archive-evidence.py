#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Archive completed native qualification and both failed harness attempts."""
from __future__ import annotations
import argparse,gzip,hashlib,io,json,subprocess,tarfile
from pathlib import Path

def digest(raw):return hashlib.sha256(raw).hexdigest()
def encoded(value):return (json.dumps(value,indent=2,sort_keys=True)+'\n').encode()
def identity(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=digest(raw))

def main():
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('repo','compiler-repo','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args();repo=args.repo.resolve();compiler_repo=args.compiler_repo.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=True)
    source_commit=subprocess.check_output(['git','rev-parse','700684fd'],cwd=repo,text=True).strip()
    groups={
        'first-native-failure':repo/'build/callback-dispatch-native-1',
        'native':repo/'build/callback-dispatch-native-2',
        'first-host-failure':repo/'build/callback-dispatch-host-1',
        'host':repo/'build/callback-dispatch-host-2',
        'toolchains/core':compiler_repo/'.toolchain/core-compiler',
        'toolchains/disjoint':compiler_repo/'.toolchain/disjoint-compiler-complete',
        'local-workflow-receipt':repo/'build/callback-dispatch-ci',
        'local-workflow-receipt.py':repo/'build/callback-dispatch-workflow-receipt.py',
        'local-workflow-receipt.stdout':repo/'build/callback-dispatch-workflow-receipt.stdout',
        'local-workflow-receipt.stderr':repo/'build/callback-dispatch-workflow-receipt.stderr',
        'workflow.yml':repo/'.github/workflows/native-hia-callback-dispatch.yml',
        'component.mk':repo/'tools/disk_init_callback_dispatch.mk',
    }
    native=json.loads((groups['native']/'report.json').read_bytes())
    host=json.loads((groups['host']/'report.json').read_bytes())
    assert native['status']=='COMPILED' and host['status']=='PASS'
    for key in ('first-native-failure','first-host-failure'):
        assert json.loads((groups[key]/'report.json').read_bytes())['status']=='FAIL'
    tree={}
    for row in subprocess.check_output(['git','ls-tree','-rz',source_commit],cwd=repo).split(b'\0'):
        if not row:continue
        header,path=row.split(b'\t',1);mode,kind,oid=header.split()
        if kind==b'blob':tree[path.decode()]=oid.decode()
    sources={}
    for report in (native,host):
        for name,row in report['source_inputs'].items():
            raw=(repo/name).read_bytes()
            assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
            oid=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
            assert tree[name]==oid
            value=dict(bytes=len(raw),sha256=digest(raw),git_blob=oid)
            if name in sources:assert sources[name]==value
            sources[name]=value
    (output/'source-state.json').write_bytes(encoded(dict(source_commit=source_commit,
        source_input_count=len(sources),files=sources)))
    manifest=[]
    for prefix,origin in groups.items():
        assert origin.exists()
        paths=sorted(origin.rglob('*')) if origin.is_dir() else [origin]
        for path in paths:
            if path.is_dir():continue
            assert path.is_file() and not path.is_symlink(),path
            member=prefix+'/'+path.relative_to(origin).as_posix() if origin.is_dir() else prefix
            manifest.append(dict(member=member,**identity(path)))
    archive=output/'complete-evidence.tar.xz';assert not archive.exists()
    raw_manifest=encoded(dict(schema='heptakernel.callback-dispatch-archive-files.v1',files=manifest))
    with tarfile.open(archive,'w:xz',preset=6) as stream:
        for row in manifest:
            raw=Path(row['path']).read_bytes();assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
            info=tarfile.TarInfo(row['member']);info.size=len(raw);info.mode=0o644
            stream.addfile(info,io.BytesIO(raw))
        info=tarfile.TarInfo('manifest.json');info.size=len(raw_manifest);info.mode=0o644
        stream.addfile(info,io.BytesIO(raw_manifest))
    actual={}
    with tarfile.open(archive,'r:xz') as stream:
        for member in stream:
            assert member.isfile() and member.name not in actual
            raw=stream.extractfile(member).read();actual[member.name]=dict(bytes=len(raw),sha256=digest(raw))
    expected={row['member']:dict(bytes=row['bytes'],sha256=row['sha256']) for row in manifest}
    expected['manifest.json']=dict(bytes=len(raw_manifest),sha256=digest(raw_manifest))
    assert actual==expected
    for row in manifest:assert identity(row['path'])=={key:row[key] for key in ('path','bytes','sha256')}
    (output/'archive-manifest.json.gz').write_bytes(gzip.compress(raw_manifest,mtime=0))
    copies={}
    for key in ('native','host','first-native-failure','first-host-failure'):
        original=groups[key]/'report.json';target=output/(key+'-report.json.gz')
        raw=original.read_bytes();target.write_bytes(gzip.compress(raw,mtime=0))
        assert gzip.decompress(target.read_bytes())==raw
        copies[key]=dict(original=identity(original),stored=identity(target))
    receipt=dict(schema='heptakernel.callback-dispatch-local-qualification.v1',status='PASS',
        source_commit=source_commit,base_commit='61aaef44a4035141cdaa0827238610fbf999b045',
        execution_date='2026-12-18',execution_kind='local native host qualification; no GitHub Actions claim',
        archive=identity(archive),archive_members=len(actual),original_file_count=len(manifest),
        original_file_bytes=sum(row['bytes'] for row in manifest),full_member_roundtrip_verified=True,
        all_original_files_reread_unchanged=True,source_state=identity(output/'source-state.json'),
        archive_manifest=identity(output/'archive-manifest.json.gz'),report_copies=copies,
        compilers=native['compilers'],compiler_qualification=native['compiler_qualification'],
        graph={key:native['graph']['prelink'][key] for key in ('objects','records','relocations','object_capacity','code')},
        caller_object_sha256=native['caller']['object_sha256'],caller_text_bytes=native['caller']['text_bytes'],
        original_provider_object_sha256=native['providers']['native_disk_init_callback_finish']['object_sha256'],
        stack={key:native['stack'][key] for key in ('export_stack_bytes','with_one_call_return_bytes','required_stack_bytes','fixed_stack_bytes')},
        host_counts={key:host[key] for key in ('ordinary_buffer_calls','protected_dispatch_calls',
            'compiled_control_calls','total_native_dispatch_calls','original_provider_calls',
            'original_provider_admitted_calls','controlled_provider_calls','repeated_root_calls',
            'complete_root_bytes_compared','guard_bytes_compared')},
        failed_attempts_preserved=True,failed_attempt_reasons=[
            'native verifier initially assumed import-before-export records; compiler emits export-before-import',
            'initial host provider-collision control made a block unreachable; production HIA unchanged; corrected control keeps graph and returns wrong code'],
        guest_executions=0,privileged_host_executions=0,runtime_qualified=False,full_linux_acceptance='HOLD',
        archive_script=identity(Path(__file__).resolve()))
    (output/'local-summary.json').write_bytes(encoded(receipt));assert identity(archive)==receipt['archive']
    print(json.dumps(dict(status='PASS',archive_bytes=receipt['archive']['bytes'],
        archive_sha256=receipt['archive']['sha256'],archive_members=len(actual),source_inputs=len(sources))))

if __name__=='__main__':main()
