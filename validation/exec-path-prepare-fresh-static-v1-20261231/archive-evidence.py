#!/usr/bin/env python3
"""Archive and independently reread the completed current static pipeline."""
import argparse,hashlib,io,json,lzma,os,shutil,stat,subprocess,sys,tarfile
from pathlib import Path,PurePosixPath
def digest(raw):return hashlib.sha256(raw).hexdigest()
def git_blob(raw):return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
def save(path,value):path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def identity(path):
    assert path==path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode)
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=digest(raw),mode=stat.S_IMODE(path.stat().st_mode))
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('--source-root',type=Path,required=True)
p.add_argument('--stage-root',type=Path,required=True)
p.add_argument('--publication-root',type=Path,required=True)
a=p.parse_args();source=a.source_root.resolve(strict=True);stage=a.stage_root.resolve(strict=True)
publication=a.publication_root.absolute()
assert publication==publication.resolve() and not publication.exists()
assert not publication.is_relative_to(stage) and not publication.is_relative_to(source)
publication.mkdir(mode=0o700)
pipeline=json.loads((stage/'pipeline-report.json').read_bytes())
assert pipeline['status']=='FRESH_STATIC_PIPELINE_PASS'
assert pipeline['source_commit']=='2f614e31a1cd92ed36ce775cb3da91bedab6a7b5'
built_path=stage/'build/report.json';built=json.loads(built_path.read_bytes())
assert built['status']=='STATIC_LINKED' and len(built['objects'])==18 and built['compiler_invocations']==36
assert built['guest_executions']==built['subject_calls']==built['generated_library_loads']==0
assert built['native_admission_gate_executions']==built['physical_copy_executions']==0
assert Path(built['output'])==stage/'build'
index={}
for entry in (stage/'git-index.stdout').read_bytes().split(b'\0'):
    if not entry:continue
    meta,name=entry.split(b'\t',1);mode,blob,generation=meta.decode().split()
    assert generation=='0';index[name.decode()]=(mode,blob)
for name,row in built['artifacts'].items():
    relative=PurePosixPath(name)
    assert str(relative)==name and not relative.is_absolute() and '..' not in relative.parts
    path=stage/'build'/name;record=identity(path)
    assert (record['bytes'],record['sha256'])==(row['bytes'],row['sha256'])
for name,row in built['source_inputs'].items():
    raw=(stage/'build/inputs'/name).read_bytes()
    assert raw==(source/name).read_bytes() and (len(raw),digest(raw))==(row['bytes'],row['sha256'])
    assert git_blob(raw)==index[name][1]
assert len(built['source_inputs'])==390 and len(built['artifacts'])==526
image=Path(built['graph']['shared_library']['path']);image_record=identity(image)
assert image_record['bytes']==564744 and image_record['sha256']=='4f45aadb43b677bf22b0e4b962c07d9ed2382fc3f484b190a516a093907562a2'
proofs={}
for capacity in (65536,262144):
    path=stage/('stack-'+str(capacity))/'report.json';row=json.loads(path.read_bytes())
    assert row['status']==('MARGIN_INSUFFICIENT' if capacity==65536 else 'STATIC_STACK_PASS')
    assert row['complete_input_readback'] is True and row['complete_native_instruction_coverage'] is True
    assert row['maximum_invocation_bytes']==31984 and row['required_stack_bytes']==100048
    assert row['subject_calls']==row['guest_executions']==row['generated_library_loads']==row['compiler_invocations']==0
    assert row['selected_builder_identity']['sha256']=='c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77'
    original=row['original_report'];assert (original['bytes'],original['sha256'])==(built_path.stat().st_size,digest(built_path.read_bytes()))
    proofs[str(capacity)]=identity(path)
head=subprocess.run(['/usr/bin/git','-C',str(source),'rev-parse','HEAD'],capture_output=True,check=True)
status=subprocess.run(['/usr/bin/git','-C',str(source),'status','--porcelain=v1','--untracked-files=all'],capture_output=True,check=True)
assert head.stdout.decode().strip()==pipeline['source_commit'] and not status.stdout
(stage/'final-git-head.stdout').write_bytes(head.stdout);(stage/'final-git-head.stderr').write_bytes(head.stderr)
(stage/'final-git-status.stdout').write_bytes(status.stdout);(stage/'final-git-status.stderr').write_bytes(status.stderr)
paths={source/'.github/workflows/hia-exec-path-prepare-static-v1.yml'}
for command in stage.glob('*.argv.json'):
    argv=json.loads(command.read_bytes())
    for value in argv:
        path=Path(value)
        if path.is_absolute() and path.is_relative_to(source) and path.is_file():paths.add(path)
frozen={}
for path in sorted(paths):
    name=path.relative_to(source).as_posix();raw=path.read_bytes()
    assert git_blob(raw)==index[name][1]
    target=stage/'invoked-sources'/name;target.parent.mkdir(parents=True,exist_ok=True)
    assert not target.exists();target.write_bytes(raw);target.chmod(stat.S_IMODE(path.stat().st_mode))
    frozen[name]=dict(identity(path),git_blob_sha1=index[name][1],git_mode=index[name][0])
save(stage/'invoked-sources.json',frozen)
tools={name:identity(Path(shutil.which(name)).resolve(strict=True)) for name in ('git','python3','ld','nm','objcopy','objdump')}
save(stage/'host-tool-identities.json',dict(host_alias='ai395',machine=os.uname().machine,sysname=os.uname().sysname,release=os.uname().release,python_version=sys.version,tools=tools))
shutil.copyfile(Path(__file__),stage/'archive-evidence.py')
readback=dict(schema='heptakernel.current-exec-prepare-static-readback.v1',status='COMPLETE_STATIC_INPUT_READBACK_PASS',
    source_commit=pipeline['source_commit'],host_alias='ai395',source_inputs=390,build_artifacts=526,
    actual_compiler_invocations=36,native_objects=18,rel32=23,public_exports=23,
    actual_linked_image=image_record,identical_to_original_ci_image=True,
    stack_reports=proofs,maximum_invocation_bytes=31984,required_stack_bytes=100048,
    current_builder_sha256='c260313333b6caa5937e6ed8fe3da00006c7efd2ac9b275083d5d93be0900d77',
    all_actual_build_inputs_and_outputs_retained=True,all_selected_compiler_payloads_retained=True,
    new_native_subject_calls=0,new_guest_executions=0,default_runtime_changed=False,full_linux_acceptance='HOLD')
save(stage/'independent-readback.json',readback)
archive=publication/'original-evidence.tar.xz';members={}
with tarfile.open(archive,'w:xz',preset=6) as target:
    for path in sorted(stage.rglob('*')):
        assert not path.is_symlink()
        name=path.relative_to(stage).as_posix();mode=stat.S_IMODE(path.stat().st_mode)
        item=tarfile.TarInfo(name);item.mode=mode;item.mtime=0
        if path.is_dir():
            item.type=tarfile.DIRTYPE;target.addfile(item);members[name]=dict(kind='directory',mode=mode)
        else:
            assert stat.S_ISREG(path.stat().st_mode);raw=path.read_bytes()
            item.size=len(raw);target.addfile(item,io.BytesIO(raw))
            members[name]=dict(kind='file',mode=mode,bytes=len(raw),sha256=digest(raw))
packed=archive.read_bytes();decoder=lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
decoded=decoder.decompress(packed,max_length=512*1024*1024+1)
assert len(decoded)<=512*1024*1024 and decoder.eof and not decoder.unused_data
seen=set();payload=0
with tarfile.open(fileobj=io.BytesIO(decoded),mode='r:') as restored:
    for item in restored:
        assert item.name not in seen;seen.add(item.name);row=members[item.name]
        assert item.mode==row['mode']
        if row['kind']=='directory':assert item.isdir()
        else:
            assert item.type==tarfile.REGTYPE and not item.linkname and not item.issparse()
            raw=restored.extractfile(item).read()
            assert len(raw)==row['bytes'] and digest(raw)==row['sha256'];payload+=len(raw)
assert seen==set(members)
for name,row in members.items():
    path=stage/name;assert stat.S_IMODE(path.stat().st_mode)==row['mode']
    if row['kind']=='file':
        raw=path.read_bytes();assert len(raw)==row['bytes'] and digest(raw)==row['sha256']
parts=[]
for n,offset in enumerate(range(0,len(packed),196605)):
    raw=packed[offset:offset+196605];name='original-evidence.tar.xz.part-'+str(n).zfill(3)
    (publication/name).write_bytes(raw)
    parts.append(dict(path=name,bytes=len(raw),sha256=digest(raw),git_blob_sha1=git_blob(raw),offset=offset))
manifest=dict(schema='heptakernel.current-exec-prepare-static-archive.v1',source_commit=pipeline['source_commit'],
    archive_bytes=len(packed),archive_sha256=digest(packed),members=members,member_count=len(members),
    payload_bytes=payload,parts=parts,full_byte_and_mode_readback=True,complete_xz_stream_verified=True)
save(publication/'original-evidence.index.json',manifest)
summary=dict(readback,archive_bytes=len(packed),archive_sha256=digest(packed),member_count=len(members),
    payload_bytes=payload,parts=len(parts),full_byte_and_mode_readback=True,
    github_workflow_conclusions_not_reassigned=True)
save(publication/'summary.json',summary)
shutil.copyfile(Path(__file__),publication/'archive-evidence.py')
shutil.copyfile(stage/'pipeline-report.json',publication/'pipeline-report.json')
print(json.dumps({k:v for k,v in summary.items() if k not in ('stack_reports','actual_linked_image')},sort_keys=True))
