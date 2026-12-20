#!/usr/bin/env python3
"""Capture completed local host evidence without assigning runtime or guest credit."""
from __future__ import annotations
import gzip
import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile

HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
COMMIT='1467ab314d473695bd5bb8250b68b373f4bf2d0b'
DIRECTORIES=('build/d98-component','build/d98-component-host','build/d98-transport',
             'build/d98-component-reuse','.toolchain/core-compiler','.toolchain/disjoint-compiler-r2')


def digest(raw):return hashlib.sha256(raw).hexdigest()
def read(name):return json.loads((ROOT/name).read_bytes())
def receipt(path):
    path=Path(path);raw=path.read_bytes()
    return dict(path=str(path.resolve()),bytes=len(raw),sha256=digest(raw))
def write(name,value):(HERE/name).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')


def split_archive():
    manifest=json.loads((HERE/'archive-manifest.json').read_bytes())
    archive=HERE/'local-evidence.tar.gz';raw=archive.read_bytes()
    assert len(raw)==manifest['archive']['bytes'] and digest(raw)==manifest['archive']['sha256']
    limit=2*1024*1024;parts=[];rebuilt=hashlib.sha256();total=0
    for index,offset in enumerate(range(0,len(raw),limit),1):
        chunk=raw[offset:offset+limit];name=f'local-evidence.tar.gz.part{index:02d}'
        path=HERE/name
        if path.exists():assert path.read_bytes()==chunk
        else:path.write_bytes(chunk)
        reread=path.read_bytes();assert reread==chunk
        rebuilt.update(reread);total+=len(reread)
        parts.append(dict(index=index,path=name,offset=offset,bytes=len(chunk),sha256=digest(chunk)))
    assert total==len(raw) and rebuilt.hexdigest()==manifest['archive']['sha256']
    manifest.update(archive_parts=parts,maximum_part_bytes=limit,
        repository_archive_storage='contiguous binary parts',full_tar_retained_locally=True,
        parts_reassemble_to_exact_archive=True)
    write('archive-manifest.json',manifest)
    summary=json.loads((HERE/'summary.json').read_bytes())
    summary.update(archive_manifest=receipt(HERE/'archive-manifest.json'),archive_parts=parts,
        archive_part_count=len(parts),repository_archive_storage='contiguous binary parts',
        nonduplicated_dispatcher_executions=1797,reuse_additional_dispatcher_executions=0,
        readback_additional_dispatcher_executions=0)
    write('summary.json',summary)
    upload=['README.md','capture.py','verify_archive.py','source-bindings.json',
            'archive-manifest.json','summary.json',*[row['path'] for row in parts]]
    write('upload-manifest.json',dict(excluded_local_files=['local-evidence.tar.gz'],
        files=[dict(path=name,bytes=(HERE/name).stat().st_size,
                    sha256=digest((HERE/name).read_bytes())) for name in upload]))
    print(json.dumps(dict(status='PASS',parts=len(parts),archive_bytes=total,
                         archive_sha256=rebuilt.hexdigest(),members=manifest['member_count']),sort_keys=True))


def main():
    component=read('build/d98-component/report.json')
    host=read('build/d98-component-host/report.json')
    transport=read('build/d98-transport/report.json')
    reused=read('build/d98-component-reuse/report.json')
    readback=read('build/d98-component-host/qualifier-readback.json')
    assert component['status']==reused['status']=='COMPILED'
    assert host['status']==transport['status']==readback['status']=='PASS'
    assert host['total_native_dispatch_calls']==1125
    assert (host['ordinary_buffer_calls'],host['protected_dispatch_calls'],host['compiled_control_calls'])==(885,232,8)
    assert (transport['native_entries'],transport['original_calls'],transport['controlled_calls'])==(672,352,320)
    assert (transport['original_provider_calls'],transport['controlled_provider_calls'])==(96,64)
    assert (transport['normal_returns'],transport['fatal_returns'],transport['terminal_returns'])==(104,440,128)
    assert host['guest_executions']==transport['guest_executions']==0
    assert host['privileged_operations']==transport['privileged_calls']==0
    assert component['providers']==reused['providers']
    assert component['original_provider_report']==reused['original_provider_report']
    assert component['caller']['object_sha256']==reused['caller']['object_sha256']
    assert readback['readback']['native_executions_added']==0
    reports={name:receipt(ROOT/name/'report.json') for name in DIRECTORIES[:4]}
    reports['component_trace_readback']=receipt(ROOT/'build/d98-component-host/qualifier-readback.json')
    inputs={}
    for report in (component,host,transport,reused):
        for name,row in report['source_inputs'].items():
            assert name not in inputs or inputs[name]==row
            inputs[name]=row
    for key in ('checker',):
        row=readback[key];name=str(Path(row['path']).relative_to(ROOT))
        assert name not in inputs or inputs[name]==row
        inputs[name]=row
    tree={}
    for entry in subprocess.check_output(['git','ls-tree','-rz',COMMIT],cwd=ROOT).split(b'\0'):
        if not entry:continue
        metadata,name=entry.split(b'\t',1);mode,kind,object_id=metadata.split()
        assert kind==b'blob'
        tree[name.decode()]=(mode.decode(),object_id.decode())
    source_rows=[]
    for name,row in sorted(inputs.items()):
        path=ROOT/name
        assert receipt(path)==row and name in tree
        mode,object_id=tree[name]
        raw=subprocess.check_output(['git','cat-file','blob',object_id],cwd=ROOT)
        assert raw==path.read_bytes() and digest(raw)==row['sha256']
        source_rows.append(dict(path=name,bytes=len(raw),sha256=digest(raw),git_mode=mode,git_blob=object_id))
    write('source-bindings.json',dict(source_commit=COMMIT,status='PASS',
        recorded_input_files=len(source_rows),all_recorded_sources_equal_candidate_git_blobs=True,files=source_rows))
    files=[]
    for directory in DIRECTORIES:
        for path in sorted((ROOT/directory).rglob('*')):
            assert not path.is_symlink()
            if path.is_file():files.append(path)
    assert len(files)==len(set(files))
    members=[];archive=HERE/'local-evidence.tar.gz'
    assert not archive.exists()
    with archive.open('wb') as raw_stream:
        with gzip.GzipFile(filename='',mode='wb',fileobj=raw_stream,mtime=0,compresslevel=9) as zipped:
            with tarfile.open(fileobj=zipped,mode='w|',format=tarfile.PAX_FORMAT) as saved:
                for path in files:
                    name=str(path.relative_to(ROOT));raw=path.read_bytes()
                    info=tarfile.TarInfo(name);info.size=len(raw)
                    info.mode=0o755 if path.stat().st_mode&0o111 else 0o644
                    info.uid=info.gid=info.mtime=0;info.uname=info.gname=''
                    saved.addfile(info,io.BytesIO(raw))
                    members.append(dict(path=name,bytes=len(raw),sha256=digest(raw),mode=info.mode))
    inventory={row['path']:row for row in members}
    with tarfile.open(archive,'r:gz') as saved:
        actual=saved.getmembers()
        assert len(actual)==len(inventory) and {item.name for item in actual}==set(inventory)
        for item in actual:
            assert item.isfile();raw=saved.extractfile(item).read();row=inventory[item.name]
            assert len(raw)==row['bytes'] and digest(raw)==row['sha256'] and item.mode==row['mode']
    for path,row in zip(files,members,strict=True):
        raw=path.read_bytes();assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
    archive_id=receipt(archive)
    write('archive-manifest.json',dict(status='PASS',source_commit=COMMIT,
        archive=archive_id,member_count=len(members),uncompressed_bytes=sum(row['bytes'] for row in members),
        complete_output_directories=list(DIRECTORIES),members=members,
        entire_archive_reread_and_matched=True,all_live_inputs_reread_after_archive=True))
    write('summary.json',dict(schema='heptakernel.callback-dispatch-runtime98-host-evidence.v1',status='PASS',
        candidate_commit=COMMIT,scope='standalone component and current production transport; no full-runtime admission',
        reports=reports,source_bindings=receipt(HERE/'source-bindings.json'),archive=archive_id,
        archive_manifest=receipt(HERE/'archive-manifest.json'),native_graph_objects=2,
        native_graph_abi_records=3,native_graph_external_calls=1,native_gate_capacity=24,
        caller_text_bytes=component['caller']['text_bytes'],caller_object_sha256=component['caller']['object_sha256'],
        component_native_dispatch_calls=1125,production_transport_native_dispatch_calls=672,
        compiled_incorrect_dispatcher_controls=8,protected_component_dispatch_calls=232,
        component_original_provider_calls=261,component_original_provider_admitted_calls=203,
        component_controlled_provider_calls=154,transport_original_provider_calls=96,
        transport_controlled_provider_calls=64,provider_shared_without_recompilation=True,
        shared_original_provider_report=component['original_provider_report'],
        standalone_required_stack_bytes=component['stack']['required_stack_bytes'],
        standalone_fixed_stack_bytes=component['stack']['fixed_stack_bytes'],
        transport_bytes=transport['production_transport_binding']['bytes'],
        host_readback_native_executions_added=0,guest_executions=0,privileged_host_executions=0,
        full98_object_runtime_built_by_this_archive=False,full_runtime_stack_proof_qualified=False,
        github_actions_execution_claimed=False,full_hia_rewrite_complete=False,full_linux_acceptance='HOLD'))
    print(json.dumps(dict(status='PASS',source_files=len(source_rows),archive_members=len(members),
                         archive_bytes=archive_id['bytes'],archive_sha256=archive_id['sha256']),sort_keys=True))
    split_archive()


if __name__=='__main__':
    if sys.argv[1:]==['--parts-existing']:split_archive()
    else:
        assert not sys.argv[1:]
        main()
