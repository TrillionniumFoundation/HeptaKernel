#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read only the fixed original 936573f9 author failure; execute no archived program."""
from __future__ import annotations
import argparse,hashlib,json,os,stat,sys,urllib.error,urllib.parse,urllib.request,zipfile
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='TrillionniumFoundation/HeptaKernel'
SCHEMA='heptakernel.tls-mixed-prelink-original-author-failure.v1'
PREFIX='build/tls-mixed-prelink-source/gate/'
CORE='build/tls-mixed-prelink-source/core/'
CASE=dict(head='936573f924410ff471df466577b94606091c9b0a',
    run=49435930921,job=152172756576,artifact=16830852492,
    archive_bytes=2032526,
    archive_sha256='b9691263f580c9ab3970d0780ef3653e9dc28c29a3fc1ef9148ac61ecb3c6bb4',
    stderr_bytes=2262,
    stderr_sha256='77293b69b6440c5b263a3655fac4f3e9419d20bc0c10d8a0620cb2620bd766b1')
WORKFLOW='.github/workflows/tls-mixed-prelink-author-failure-readback.yml'
DOC='docs/tls-mixed-prelink-author-failure-readback.md'
ORIGINAL_INPUTS=json.loads(r'''{
  "tools/author_hia_tls_mixed_prelink.py": {
    "bytes": 27032,
    "sha256": "2af975ea434037c52cd1063cddc715242580148af0e49a37c2a443fae2bf81bc",
    "git_blob": "0331b85883b9d1b12334166ca018d9738979e1a5"
  },
  "tests/disk_init_tls_mixed_prelink_support.py": {
    "bytes": 30550,
    "sha256": "f9df5caa03d8fa40cfbbec96e13fdc72a578c1d6199002246ac1382b9410c9bf",
    "git_blob": "d526b7f4618c96c8f0674bc96ce7b3d9550694c1"
  },
  "compatibility/hia-tls-mixed-prelink-abi.json": {
    "bytes": 3343,
    "sha256": "15ccce10d6ec8ad79f03ca53cf3461283277cb2bf6ef991c4487a29580f7f7a0",
    "git_blob": "9e53415cecf27d8ae4ae6950210c95df6dfdc089"
  },
  "docs/native-hia-tls-mixed-prelink.md": {
    "bytes": 15185,
    "sha256": "2e62d474cfcb53a399d888cc5fc009692a49780c2cfc834b0cf27872411d7b2b",
    "git_blob": "31f32afcc14e337dfe6b9764a4418079a751f05f"
  },
  ".github/workflows/native-hia-tls-mixed-prelink-source.yml": {
    "bytes": 6134,
    "sha256": "29430028a80ae4447f81384c690b19f935dbf68fb7c66731021dc19f348e113d",
    "git_blob": "6eddd591a16b15221188afee9d7942e0c93cf230"
  }
}''')

# Transport and CRC reader bodies copied byte-for-byte from reviewed 7c681bfa.
# No decoder, author, compiler or subject-loading code is copied.
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def write_json(path,value):
    path=Path(path);path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,file,code,message,headers,newurl):return None
class HTTPSOnly(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,request,file,code,message,headers,newurl):
        parsed=urllib.parse.urlsplit(newurl)
        assert parsed.scheme=='https' and parsed.hostname and parsed.username is parsed.password is None
        assert 'Authorization' not in request.headers
        return super().redirect_request(request,file,code,message,headers,newurl)
def api_request(path,token,case):
    RUN,JOB,ARTIFACT=case['run'],case['job'],case['artifact']
    allowed=(f'/repos/{REPOSITORY}/actions/runs/{RUN}',
        f'/repos/{REPOSITORY}/actions/jobs/{JOB}',
        f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}',
        f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}/zip')
    assert path in allowed
    return urllib.request.Request('https://api.github.com'+path,headers={
        'Accept':'application/vnd.github+json','Authorization':'Bearer '+token,
        'X-GitHub-Api-Version':'2022-11-28','User-Agent':'HeptaKernel-read-only-artifact-diagnostic'})
def metadata(path,token,target,case):
    request=api_request(path,token,case)
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=60) as response:
        assert response.status==200 and response.geturl()==request.full_url
        raw=response.read(4*1024*1024+1)
    assert len(raw)<=4*1024*1024
    target.write_bytes(raw)
    return json.loads(raw)
def download(token,target,case):
    ARTIFACT,ARCHIVE_BYTES,ARCHIVE_SHA256=case['artifact'],case['archive_bytes'],case['archive_sha256']
    request=api_request(f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}/zip',token,case)
    try:
        response=urllib.request.build_opener(NoRedirect()).open(request,timeout=60)
    except urllib.error.HTTPError as error:
        assert error.code==302,('artifact redirect',error.code)
        location=error.headers['Location'];error.close()
    else:
        response.close();raise AssertionError('expected GitHub artifact redirect')
    parsed=urllib.parse.urlsplit(location)
    assert parsed.scheme=='https' and parsed.hostname and parsed.username is parsed.password is None
    # The repository token is sent only to api.github.com. It is never
    # forwarded to the signed artifact URL or stored in the output.
    public=urllib.request.Request(location,headers={'User-Agent':'HeptaKernel-read-only-artifact-diagnostic'})
    with urllib.request.build_opener(HTTPSOnly()).open(public,timeout=120) as response:
        assert response.status==200 and urllib.parse.urlsplit(response.geturl()).scheme=='https'
        raw=response.read(ARCHIVE_BYTES+1)
    assert len(raw)==ARCHIVE_BYTES and sha(raw)==ARCHIVE_SHA256
    target.write_bytes(raw)
    return dict(redirect_host=parsed.hostname,repository_token_forwarded=False,
        exact_archive_size_and_sha256_checked=True)

def checked_members(archive):
    infos=archive.infolist();names=[item.filename for item in infos]
    assert len(names)==len(set(names)) and 1<=len(names)<=256
    assert sum(item.file_size for item in infos)<=128*1024*1024
    rows=[]
    for item in infos:
        path=PurePosixPath(item.filename)
        assert item.filename and not path.is_absolute() and '..' not in path.parts
        assert '\x00' not in item.filename and '\\' not in item.filename
        assert item.filename==path.as_posix()+('/' if item.is_dir() else '')
        mode=item.external_attr>>16
        assert stat.S_IFMT(mode) in (0,stat.S_IFREG,stat.S_IFDIR)
        assert not item.flag_bits&1 and item.file_size<=16*1024*1024
        raw=archive.read(item);assert len(raw)==item.file_size
        rows.append(dict(name=item.filename,bytes=len(raw),sha256=sha(raw),
            compressed_bytes=item.compress_size,CRC32=f'{item.CRC:08x}',
            compression=item.compress_type,external_attributes=item.external_attr,
            directory=item.is_dir()))
    return {item.filename:item for item in infos},rows

def selected_member(archive,infos,name,output,selected):
    item=infos[name];assert not item.is_dir() and item.file_size<=16*1024*1024
    raw=archive.read(item);assert len(raw)==item.file_size
    target=output/'selected-members'/name
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    assert target.read_bytes()==raw
    selected.append(dict(member=name,original_bytes=len(raw),original_sha256=sha(raw),
        CRC32=f'{item.CRC:08x}',file=identity(target)))
    return raw

def print_original(marker,raw):
    text=raw.decode('utf-8');print(marker+'_BEGIN');sys.stdout.write(text)
    if not text.endswith('\n'):sys.stdout.write('\n')
    print(marker+'_END')


def forbid_execution(event,args):
    if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn',
                 'os.fork','os.forkpty','ctypes.dlopen','ctypes.dlsym'):
        raise AssertionError(('diagnostic executes no programs or libraries',event))

def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def diagnose(output):
    output=Path(output).resolve()
    assert output.is_relative_to(ROOT/'build') and not output.exists()
    output.mkdir(parents=True)
    assert os.environ.get('GITHUB_REPOSITORY')==REPOSITORY
    current_commit=os.environ['GITHUB_SHA']
    assert len(current_commit)==40 and all(c in '0123456789abcdef' for c in current_commit)
    token=os.environ['GH_TOKEN']
    sys.addaudithook(forbid_execution)
    result=dict(schema=SCHEMA,status='FAIL',source_commit=current_commit,
        original_source_commit=CASE['head'],original_run_id=CASE['run'],
        original_job_id=CASE['job'],original_artifact_id=CASE['artifact'],
        new_author_invocations=0,new_compiler_invocations=0,new_disassembler_invocations=0,
        new_native_subject_entries=0,new_provider_entries=0,new_guest_executions=0,
        archive_programs_imported_or_executed=False,runtime_qualified=False,
        mixed_graph_admitted=False,full_linux_acceptance='HOLD')
    try:
        source_paths=[Path(__file__).resolve(),ROOT/WORKFLOW,ROOT/DOC]
        sources={str(path.relative_to(ROOT)):identity(path) for path in source_paths}
        for name,row in sources.items():
            target=output/'diagnostic-inputs'/name
            target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes((ROOT/name).read_bytes())
            assert identity(target)['sha256']==row['sha256']
        run=metadata(f'/repos/{REPOSITORY}/actions/runs/{CASE["run"]}',token,output/'api-run.json',CASE)
        job=metadata(f'/repos/{REPOSITORY}/actions/jobs/{CASE["job"]}',token,output/'api-job.json',CASE)
        artifact=metadata(f'/repos/{REPOSITORY}/actions/artifacts/{CASE["artifact"]}',
                          token,output/'api-artifact.json',CASE)
        assert run['id']==CASE['run'] and run['head_sha']==CASE['head']
        assert run['status']=='completed' and run['conclusion']=='failure'
        assert run['repository']['full_name']==REPOSITORY
        assert job['id']==CASE['job'] and job['run_id']==CASE['run']
        assert job['status']=='completed' and job['conclusion']=='failure'
        assert artifact['id']==CASE['artifact'] and not artifact['expired']
        assert artifact['size_in_bytes']==CASE['archive_bytes']
        assert artifact['digest']=='sha256:'+CASE['archive_sha256']
        assert artifact['workflow_run']['id']==CASE['run']
        assert artifact['workflow_run']['head_sha']==CASE['head']
        archive_path=output/'original-artifact.zip'
        transport=download(token,archive_path,CASE)
        selected=[]
        with zipfile.ZipFile(archive_path) as archive:
            infos,inventory=checked_members(archive)
            write_json(output/'original-member-inventory.json',inventory)
            def read(name):
                return selected_member(archive,infos,name,output,selected)
            stderr=read(PREFIX+'author-0.stderr')
            stdout=read(PREFIX+'author-0.stdout')
            command_raw=read(PREFIX+'author-0.command.json')
            failure_raw=read(PREFIX+'compiled-report.json')
            bootstrap_raw=read(CORE+'bootstrap-report.json')
            assert stdout==b'' and len(stderr)==CASE['stderr_bytes']
            assert sha(stderr)==CASE['stderr_sha256']
            print_original('TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_STDERR',stderr)
            command=json.loads(command_raw);failure=json.loads(failure_raw)
            original_root='/__w/HeptaKernel/HeptaKernel'
            assert command['argv']==['/usr/bin/python3','-I','-S','-B',
                original_root+'/tools/author_hia_tls_mixed_prelink.py',
                '--root',original_root+'/.toolchain/hepta-core',
                '--output',original_root+'/'+PREFIX+'author-0']
            assert command['returncode']==1 and command['stdin'] is None
            for name,raw in (('stdout',stdout),('stderr',stderr)):
                row=command[name]
                assert row==dict(path=original_root+'/'+PREFIX+'author-0.'+name,
                    bytes=len(raw),sha256=sha(raw))
            assert failure['schema']=='heptakernel.tls-mixed-prelink-compiled.v1'
            assert failure['status']=='FAIL' and "'author-0'" in failure['error']
            assert failure['native_gate_executions']==failure['provider_object_executions']==failure['guest_executions']==0
            assert failure['runtime_qualified'] is False and failure['full_linux_acceptance']=='HOLD'
            assert not any(name.startswith(PREFIX+'compile-') for name in infos)
            assert PREFIX+'gate.o' not in infos and PREFIX+'gate.so' not in infos
            bootstrap=json.loads(bootstrap_raw)
            assert bootstrap['schema']=='heptakernel.hia-bootstrap.v1' and bootstrap['status']=='PASS'
            assert bootstrap['source']['commit']=='f33d8da316de8fdf27b504371f1a5310997ff548'
            assert bootstrap['source']['worktree_clean'] is True
            assert bootstrap['native_compiler_bytes']==673903
            assert bootstrap['native_compiler_sha256']=='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
            bindings={}
            for name,wanted in ORIGINAL_INPUTS.items():
                raw=read(name);saved=read(PREFIX+'inputs/'+name)
                current=(ROOT/name).read_bytes()
                assert raw==saved==current
                observed=dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))
                assert observed==wanted
                bindings[name]=observed
            write_json(output/'original-source-bindings.json',bindings)
        assert len(selected)==15 and len({row['member'] for row in selected})==15
        write_json(output/'selected-members.json',selected)
        with zipfile.ZipFile(archive_path) as archive:
            for row in selected:
                target=Path(row['file']['path'])
                assert identity(target)==row['file']
                assert target.read_bytes()==archive.read(row['member'])
        assert archive_path.stat().st_size==CASE['archive_bytes']
        assert sha(archive_path.read_bytes())==CASE['archive_sha256']
        for name,row in sources.items():
            assert identity(ROOT/name)==row
            assert (output/'diagnostic-inputs'/name).read_bytes()==(ROOT/name).read_bytes()
        for name,row in bindings.items():
            raw=(ROOT/name).read_bytes()
            assert dict(bytes=len(raw),sha256=sha(raw),git_blob=git_blob(raw))==row
        result.update(status='PASS',original_author_returncode=1,
            original_gate_source_compiles=0,original_stack_transitive_bytes=None,
            original_stack_required_bytes=None,original_failure_preserved=True,
            original_author_stderr=dict(bytes=len(stderr),sha256=sha(stderr)),
            original_author_stdout=dict(bytes=0,sha256=sha(stdout)),
            original_author_command=command,original_compiled_report=failure,
            original_bootstrap_status=bootstrap['status'],
            original_core_compiler=dict(bytes=bootstrap['native_compiler_bytes'],
                sha256=bootstrap['native_compiler_sha256'],source=bootstrap['source']),
            original_source_inputs=bindings,diagnostic_source_inputs=sources,
            original_archive=identity(archive_path),transport=transport,
            all_members_crc_and_sha256_read=True,archive_member_count=len(inventory),
            archive_file_count=sum(not row['directory'] for row in inventory),
            selected_members=selected,all_selected_bytes_reread=True,
            python=dict(version=sys.version,executable=identity(Path(sys.executable).resolve())),
            diagnosis_scope='Exact original stderr and data readback; no author rerun or new compiler result')
        print_original('TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_COMMAND',command_raw)
        print_original('TLS_MIXED_PRELINK_ORIGINAL_COMPILED_REPORT',failure_raw)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error))
        raise
    finally:
        result['output_files']={str(path.relative_to(output)):dict(identity(path),
            mode=stat.S_IMODE(path.stat().st_mode))
            for path in sorted(output.rglob('*')) if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
        print('TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_ARTIFACT_RECEIPT_BEGIN')
        print(json.dumps(result,sort_keys=True,indent=2))
        print('TLS_MIXED_PRELINK_ORIGINAL_AUTHOR_ARTIFACT_RECEIPT_END')
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',required=True)
    args=parser.parse_args()
    diagnose(args.output)

if __name__=='__main__':
    main()
