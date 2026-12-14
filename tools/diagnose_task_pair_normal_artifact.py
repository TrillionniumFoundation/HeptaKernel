#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the exact retained task-pair failure artifact; execute no subject."""
from __future__ import annotations
import argparse,hashlib,io,json,os,re,stat,sys,urllib.error,urllib.parse,urllib.request,zipfile
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='TrillionniumFoundation/HeptaKernel'
HEAD='451bfbcfad003fed2902f9d2de2052a6cadadf6e'
RUN=49418708122
JOB=152113100024
ARTIFACT=16822306552
ARCHIVE_BYTES=74090506
ARCHIVE_SHA256='c811dffe3fde831e2e60bc0bdeab106bde0a34238ccba8dcbca757f385a5a323'
SCHEMA='heptakernel.task-pair-register-persistence-artifact-diagnostic.v1'
PREFIX='build/task-pair-normal-guests/'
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
def api_request(path,token):
    allowed=(f'/repos/{REPOSITORY}/actions/runs/{RUN}',
        f'/repos/{REPOSITORY}/actions/jobs/{JOB}',
        f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}',
        f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}/zip')
    assert path in allowed
    return urllib.request.Request('https://api.github.com'+path,headers={
        'Accept':'application/vnd.github+json','Authorization':'Bearer '+token,
        'X-GitHub-Api-Version':'2022-11-28','User-Agent':'HeptaKernel-read-only-artifact-diagnostic'})
def metadata(path,token,target):
    request=api_request(path,token)
    with urllib.request.build_opener(NoRedirect()).open(request,timeout=60) as response:
        assert response.status==200 and response.geturl()==request.full_url
        raw=response.read(4*1024*1024+1)
    assert len(raw)<=4*1024*1024
    target.write_bytes(raw)
    return json.loads(raw)
def download(token,target):
    request=api_request(f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}/zip',token)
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
    assert len(names)==len(set(names)) and len(names)<=10000
    rows=[]
    for item in infos:
        path=PurePosixPath(item.filename)
        assert not path.is_absolute() and '..' not in path.parts and '\x00' not in item.filename
        assert '\\' not in item.filename and item.filename
        mode=item.external_attr>>16
        assert stat.S_IFMT(mode) in (0,stat.S_IFREG,stat.S_IFDIR)
        assert not item.flag_bits&1
        rows.append(dict(name=item.filename,bytes=item.file_size,compressed_bytes=item.compress_size,
            CRC32=f'{item.CRC:08x}',compression=item.compress_type,
            external_attributes=item.external_attr,directory=item.is_dir()))
    assert sum(not item.is_dir() for item in infos)==4250
    return {item.filename:item for item in infos},rows
def selected_member(archive,infos,name,output,*,limit=64*1024*1024):
    item=infos[name];assert not item.is_dir() and item.file_size<=limit
    raw=archive.read(item);assert len(raw)==item.file_size
    target=output/'selected-members'/name
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(raw)
    return raw,dict(member=name,original_bytes=len(raw),original_sha256=sha(raw),
        CRC32=f'{item.CRC:08x}',file=identity(target))
def inspect_capture(output,archive,infos,attempt,directory,selected):
    """Read inert original files; compare bytes without changing any record."""
    assert attempt['status']=='CAPTURED' and attempt['guest_executions']==1
    assert attempt['qemu_returncode']==0 and attempt['owner_entries_observed'] is None
    assert set(attempt['dumps'])=={'kernel','parent','child','user'}
    selected_root=output/'selected-members'
    journal=[json.loads(line) for line in (selected_root/directory/'qmp.jsonl').read_bytes().decode('utf-8').splitlines()]
    requests=[row['value'] for row in journal if row['kind']=='request']
    stops=[i for i,row in enumerate(requests) if row.get('execute')=='stop']
    assert len(stops)==1
    final=[row for row in requests[stops[0]+1:]
        if row.get('execute')=='human-monitor-command'
        and row.get('arguments',{}).get('command-line')=='info registers']
    assert len(final)==1
    replies=[row['value'] for row in journal if row['kind']=='response'
        and row['value'].get('id')==final[0]['id']]
    assert len(replies)==1 and isinstance(replies[0].get('return'),str)
    text=replies[0]['return'];encoded=text.encode('utf-8')
    cpu_raw=(selected_root/directory/'cpu.txt').read_bytes()
    assert cpu_raw==encoded,('original final QMP versus raw cpu.txt',sha(encoded),sha(cpu_raw))
    with io.TextIOWrapper(io.BytesIO(cpu_raw),encoding='utf-8',newline=None) as stream:
        universal=stream.read()
    assert cpu_raw.count(b'\r\n')>0 and universal!=text
    assert universal==text.replace('\r\n','\n').replace('\r','\n')
    dump_rows={};kernel=None
    for name in ('kernel','parent','child','user'):
        member=str(directory/(name+'.bin'))
        raw,row=selected_member(archive,infos,member,output)
        selected.append(row);dump=attempt['dumps'][name]
        assert dump['file']['path']=='/__w/HeptaKernel/HeptaKernel/'+member
        assert len(raw)==dump['bytes']==dump['file']['bytes']
        assert sha(raw)==dump['file']['sha256']
        dump_rows[name]=dict(member=member,address=dump['address'],bytes=len(raw),
            sha256=sha(raw),original_identity_equal=True,file=row['file'])
        if name=='kernel':kernel=raw
    gdt_lines=[line for line in text.splitlines() if re.match(r'^\s*GDT\s*=',line,re.I)]
    assert len(gdt_lines)==1
    m=re.fullmatch(r'\s*GDT=\s*([0-9a-f]+)\s+([0-9a-f]+)\s*',gdt_lines[0],re.I)
    assert m
    address,limit=int(m[1],16),int(m[2],16)
    base=attempt['dumps']['kernel']['address'];size=limit+1
    assert size==72 and base<=address and address+size<=base+len(kernel)
    gdt=kernel[address-base:address-base+size]
    target=output/'original-live-gdt'/(attempt['board']+'-'+attempt['case']['name']+'.bin')
    target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(gdt)
    result=dict(board=attempt['board'],case=attempt['case']['name'],
        final_register_request_id=final[0]['id'],
        cpu_member=str(directory/'cpu.txt'),raw_cpu_bytes=len(cpu_raw),raw_cpu_sha256=sha(cpu_raw),
        qmp_encoded_bytes=len(encoded),qmp_encoded_sha256=sha(encoded),
        raw_QMP_utf8_equals_cpu_file=True,
        default_TextIOWrapper_equals_QMP_string=False,
        original_CRLF_sequences=cpu_raw.count(b'\r\n'),
        default_TextIOWrapper_characters=len(universal),
        original_QMP_characters=len(text),
        original_monitor_requests=requests,original_memory_dumps=dump_rows,
        original_live_GDT=dict(address=address,limit=limit,bytes=size,
            source_kernel_dump_sha256=dump_rows['kernel']['sha256'],
            file=identity(target),hex=gdt.hex(),
            tss_descriptor_offset=32,tss_access_byte=gdt[37],tss_type=gdt[37]&15),
        original_owner_entries_observed=None,complete_trace_qualification_performed=False)
    print('ORIGINAL_REGISTER_PERSISTENCE '+json.dumps(result,ensure_ascii=True,sort_keys=True))
    return result

def inspect_original(output,archive_path):
    selected=[];attempts=[];registers=[];captures=[]
    with zipfile.ZipFile(archive_path) as archive:
        infos,inventory=checked_members(archive)
        write_json(output/'zip-member-inventory.json',inventory)
        name=PREFIX+'report.json';raw,record=selected_member(archive,infos,name,output)
        selected.append(record);report=json.loads(raw)
        assert report['schema']=='heptakernel.task-pair-normal-guest.v1' and report['status']=='FAIL'
        assert report['image_report']['sha256']=='98dd8740c45b5005c3b5e10f42f849371535c68d05e783b5baa680693017cfa2'
        assert report['qemu']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        assert report['bounded_task_pair_runtime_qualified'] is report['runtime_qualified'] is False
        assert report['default_wait4_qualified'] is False
        attempt_names=sorted(n for n in infos if n.startswith(PREFIX+'guests/') and n.endswith('/attempt.json'))
        assert 1<=len(attempt_names)<=16
        for attempt_name in attempt_names:
            raw,row=selected_member(archive,infos,attempt_name,output)
            selected.append(row);attempt=json.loads(raw)
            assert attempt['schema']=='heptakernel.task-pair-normal-attempt.v1'
            assert attempt['guest_executions'] in (0,1)
            assert attempt['board'] in ('pc','q35')
            assert re.fullmatch(r'p[01]-s[01]-e(?:60|231)',attempt['case']['name'])
            assert attempt['qemu']['sha256']==report['qemu']['sha256']
            directory=PurePosixPath(attempt_name).parent
            files={};absent=[]
            for suffix in ('qmp.jsonl','serial.log','cpu.txt','interrupt.log','qemu.stdout','qemu.stderr','observation.json'):
                member=str(directory/suffix)
                if member not in infos:absent.append(suffix);continue
                raw,item=selected_member(archive,infos,member,output)
                selected.append(item);files[suffix]=item
                if suffix=='qmp.jsonl':
                    journal=[json.loads(line) for line in raw.decode('utf-8').splitlines()]
                    requests=[r['value'] for r in journal if r['kind']=='request']
                    for request in requests:
                        if request.get('execute')!='human-monitor-command':continue
                        if request.get('arguments',{}).get('command-line')!='info registers':continue
                        assert type(request['id']) is int and 0<request['id']<10000
                        responses=[r['value'] for r in journal if r['kind']=='response'
                            and r['value'].get('id')==request['id']]
                        assert len(responses)==1 and isinstance(responses[0].get('return'),str)
                        text=responses[0]['return']
                        tr=[line for line in text.splitlines(keepends=True) if re.match(r'^\s*TR\s*=',line)]
                        assert len(tr)==1
                        target=output/'register-responses'/(attempt['board']+'-'+attempt['case']['name']+'-'+str(request['id'])+'.txt')
                        target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(text.encode('utf-8'))
                        registers.append(dict(qmp_member=member,request_id=request['id'],
                            exact_TR_line=tr[0],raw_register_text=identity(target)))
                        print('ORIGINAL_QMP_REGISTERS '+json.dumps(dict(member=member,
                            request_id=request['id'],TR_line=tr[0],raw_text=text),ensure_ascii=True,sort_keys=True))
                elif suffix in ('serial.log','cpu.txt'):
                    print('ORIGINAL_TEXT_MEMBER '+json.dumps(dict(member=member,
                        raw_text=raw.decode('utf-8')),ensure_ascii=True,sort_keys=True))
            captures.append(inspect_capture(output,archive,infos,attempt,directory,selected))
            print('ORIGINAL_ATTEMPT '+json.dumps(attempt,ensure_ascii=True,sort_keys=True))
            attempts.append(dict(member=attempt_name,case=attempt['case'],board=attempt['board'],
                original_status=attempt['status'],original_guest_executions=attempt['guest_executions'],
                original_owner_entries_observed=attempt['owner_entries_observed'],
                original_error=attempt.get('error'),files=files,absent_members=absent))
    assert registers and sum(row['original_guest_executions'] for row in attempts)==report['guest_executions']
    assert report['partial_owner_entry_count_unknown'] is True and report['actual_owner_entry_calls'] is None
    write_json(output/'selected-member-manifest.json',selected)
    write_json(output/'original-register-responses.json',registers)
    write_json(output/'original-register-persistence.json',captures)
    print('ORIGINAL_FAILURE_REPORT '+json.dumps({key:report[key] for key in
        ('schema','status','guest_executions','completed_owner_entry_calls','actual_owner_entry_calls',
         'partial_owner_entry_count_unknown','bounded_task_pair_runtime_qualified','error')},ensure_ascii=True,sort_keys=True))
    return dict(original_guest_report_file=selected[0],original_guest_status=report['status'],
        original_started_guest_executions=report['guest_executions'],
        original_completed_owner_entry_calls=report['completed_owner_entry_calls'],
        original_actual_owner_entry_calls=report['actual_owner_entry_calls'],
        original_partial_owner_entry_count_unknown=report['partial_owner_entry_count_unknown'],
        original_attempts=attempts,original_register_responses=registers,
        original_register_persistence=captures,
        archive_regular_files=4250,selected_original_members=len(selected),
        unselected_members_decompressed=False)

def source_rows():
    names=('tools/diagnose_task_pair_normal_artifact.py',
        '.github/workflows/task-pair-artifact-readback.yml',
        'docs/task-pair-original-artifact-diagnostic.md')
    return {name:identity(ROOT/name) for name in names}
def diagnose(output):
    assert os.environ.get('GITHUB_REPOSITORY')==REPOSITORY
    token=os.environ.get('GH_TOKEN');assert token and '\n' not in token and '\r' not in token
    output=Path(output).resolve();assert output.is_relative_to(ROOT/'build')
    output.mkdir(parents=True,exist_ok=False)
    sources=source_rows()
    for name in sources:
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/name).read_bytes())
    result=dict(schema=SCHEMA,status='STARTED',diagnostic_source_commit=os.environ['GITHUB_SHA'],
        original_source_commit=HEAD,original_run_id=RUN,original_job_id=JOB,
        original_artifact_id=ARTIFACT,new_compiler_invocations=0,new_native_subject_entries=0,
        new_guest_executions=0,new_fault_executions=0,new_protected_memory_probes=0,
        new_modified_machine_code_executions=0,runtime_qualified=False,
        bounded_task_pair_runtime_qualified=False,default_wait4_qualified=False,
        full_linux_acceptance='HOLD',source_inputs=sources)
    write_json(output/'report.json',result)
    try:
        run=metadata(f'/repos/{REPOSITORY}/actions/runs/{RUN}',token,output/'api-original-run.json')
        job=metadata(f'/repos/{REPOSITORY}/actions/jobs/{JOB}',token,output/'api-original-job.json')
        artifact=metadata(f'/repos/{REPOSITORY}/actions/artifacts/{ARTIFACT}',token,output/'api-original-artifact.json')
        assert run['id']==RUN and run['head_sha']==HEAD and run['run_attempt']==1
        assert run['status']=='completed' and run['conclusion']=='failure'
        assert job['id']==JOB and job['run_id']==RUN and job['status']=='completed' and job['conclusion']=='failure'
        by_number={step['number']:step for step in job['steps']}
        assert all(by_number[n]['conclusion']=='success' for n in range(10,17))
        assert by_number[17]['conclusion']=='failure'
        assert by_number[17]['name']=='Run the complete normal PC and Q35 matrix with post-halt read-only observation'
        assert artifact['id']==ARTIFACT and not artifact['expired']
        assert artifact['name']=='native-task-pair-normal-'+HEAD
        assert artifact['size_in_bytes']==ARCHIVE_BYTES and artifact['digest']=='sha256:'+ARCHIVE_SHA256
        assert artifact['workflow_run']['id']==RUN and artifact['workflow_run']['head_sha']==HEAD
        archive_path=output/'original-artifact.zip'
        transport=download(token,archive_path)
        original=inspect_original(output,archive_path)
        assert source_rows()==sources
        for name in sources:assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
        assert identity(archive_path)['sha256']==ARCHIVE_SHA256
        result.update(status='PASS',scope='readback of exact original failed artifact; no execution qualification',
            archive=identity(archive_path),download_transport=transport,**original)
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
        print('TASK_PAIR_ORIGINAL_ARTIFACT_RECEIPT_BEGIN')
        print(json.dumps({key:result[key] for key in ('schema','status','original_source_commit',
            'original_run_id','original_job_id','original_artifact_id','archive',
            'original_started_guest_executions','original_completed_owner_entry_calls',
            'original_actual_owner_entry_calls','original_partial_owner_entry_count_unknown',
            'archive_regular_files','selected_original_members','original_register_responses',
            'original_register_persistence',
            'new_compiler_invocations','new_native_subject_entries','new_guest_executions',
            'runtime_qualified','bounded_task_pair_runtime_qualified','default_wait4_qualified')},sort_keys=True))
        print('TASK_PAIR_ORIGINAL_ARTIFACT_RECEIPT_END')
        return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));write_json(output/'report.json',result);raise
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args();diagnose(args.output)
if __name__=='__main__':main()
