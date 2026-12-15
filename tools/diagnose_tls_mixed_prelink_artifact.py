#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read two fixed failed gate ZIPs and decode inert bytes; execute no subject."""
from __future__ import annotations
import argparse,hashlib,json,os,re,shutil,stat,subprocess,sys,urllib.error,urllib.parse,urllib.request,zipfile
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='TrillionniumFoundation/HeptaKernel'
SCHEMA='heptakernel.tls-mixed-prelink-original-failure-artifact.v1'
PREFIX='build/tls-mixed-prelink-source/gate/'
CORE_SHA256='87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54'
CANONICAL_SHA256='bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37'
CASES={
    'e774':dict(head='e77430300014d0b97c82c5414e040a3a8e3ed90b',
        run=49425910567,job=152138088917,artifact=16827111435,
        archive_bytes=2160692,archive_sha256='8da5144d4377e9bff3e969dd877ecb14dd18cccc9c5fd22030b0c95dad7a0027',
        source_bytes=278939,source_sha256='e74da77efb67a7ce20a476cc5c35ff4b9c161837a1bda91b2460f3803c5d011d',
        failure='first compile returned 2 with empty stdout and stderr'),
    '646':dict(head='646d8bbfae7a0e175b73e4ef15ea305b5559a248',
        run=49427734743,job=152144447924,artifact=16827163280,
        archive_bytes=2321590,archive_sha256='b3148cbf7e28832960ca7855e4c4491139bbd9c1c26b08438306e17d4e828f4e',
        failure='original required <= 65536 assertion after two identical compiles')
}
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

def parameter_names(value):
    if value=='':return []
    names=[]
    for part in value.split(','):
        match=re.fullmatch(r'(v[0-9]+):[A-Za-z_][A-Za-z_0-9]*',part)
        assert match,('noncanonical parameter spelling',part)
        names.append(match[1])
    return names

def source_inventory(raw,author):
    # Count the archived text; do not import, assemble, verify or compile it.
    lines=raw.decode('utf-8').splitlines(keepends=True)
    assert lines[0]=='hia-asm.v1 hepta.hia.program.v8 selfhost_elf\n'
    names=author['function_names']
    assert isinstance(names,dict) and len(set(names.values()))==len(names)
    reverse={value:key for key,value in names.items()}
    result=[];current=None
    for number,rawline in enumerate(lines[1:],2):
        line=rawline.removesuffix('\n');assert '\r' not in line
        if current is None:
            match=re.fullmatch(r'fn (f[0-9]+)\(([^()]*)\) -> \(([^()]*)\) effects\(([^()]*)\) entry\((b[0-9]+)\)',line)
            assert match,('expected original function header',number,line)
            assert match[1] in reverse
            parameters=parameter_names(match[2])
            current=dict(name=match[1],author_name=reverse[match[1]],first_line=number,
                formal_parameters=parameters,entry=match[5],block_ids=[],
                operation_count=0,terminator_count=0,maximum_block_parameters=0,
                definitions=set(parameters),value_ids=set(parameters),lines=[rawline])
            continue
        current['lines'].append(rawline)
        if line=='end':
            assert current['block_ids'] and current['terminator_count']==len(current['block_ids'])
            assert len(current['block_ids'])==len(set(current['block_ids']))
            assert current['value_ids']==current['definitions']
            values=sorted(int(value[1:]) for value in current.pop('value_ids'))
            definitions=sorted(int(value[1:]) for value in current.pop('definitions'))
            blocks=[int(block[1:]) for block in current.pop('block_ids')]
            fragment=''.join(current.pop('lines')).encode('utf-8')
            current.update(last_line=number,source_bytes=len(fragment),source_sha256=sha(fragment),
                blocks=len(blocks),block_ids=blocks,highest_block_id=max(blocks),
                ssa_definitions=definitions,distinct_ssa_definitions=len(definitions),
                highest_ssa_value_id=max(values) if values else None,
                addressable_ssa_slots=(max(values)+1) if values else 0,
                exceeds_original_256_block_slots=max(blocks)>=256,
                exceeds_original_2048_value_slots=bool(values and max(values)>=2048))
            result.append(current);current=None;continue
        if line.startswith('block '):
            match=re.fullmatch(r'block (b[0-9]+)\(([^()]*)\)',line)
            assert match,('expected original block header',number,line)
            parameters=parameter_names(match[2])
            current['block_ids'].append(match[1]);current['definitions'].update(parameters)
            current['value_ids'].update(parameters)
            current['maximum_block_parameters']=max(current['maximum_block_parameters'],len(parameters))
            continue
        assert line.startswith('  ') and current['block_ids'],('expected operation',number,line)
        syntax=line[2:].split(' {',1)[0]
        current['value_ids'].update(re.findall(r'\bv[0-9]+\b',syntax))
        if re.match(r'(?:ret\(|jump |branch |trap )',syntax):
            current['terminator_count']+=1
        else:
            match=re.fullmatch(r'([^=]+) = [A-Za-z_][A-Za-z_0-9.]*\([^()]*\)',syntax)
            assert match,('expected original operation spelling',number,line)
            if match[1]!='_':current['definitions'].update(parameter_names(match[1]))
            current['operation_count']+=1
    assert current is None and {row['name'] for row in result}==set(reverse)
    assert len(result)==author['functions']
    assert sum(row['blocks'] for row in result)==author['blocks']
    assert sum(row['operation_count'] for row in result)==author['instructions']
    assert max(row['maximum_block_parameters'] for row in result)==author['maximum_block_parameters']
    return dict(scope='exact original HIA text inventory; no semantic qualification',functions=result,
        functions_count=len(result),blocks=sum(row['blocks'] for row in result),
        operations=sum(row['operation_count'] for row in result),
        original_per_function_block_slots=256,original_per_function_value_slots=2048,
        over_block_limit=[row['author_name'] for row in result if row['exceeds_original_256_block_slots']],
        over_value_limit=[row['author_name'] for row in result if row['exceeds_original_2048_value_slots']])

def print_original(marker,raw):
    text=raw.decode('utf-8');print(marker+'_BEGIN');sys.stdout.write(text)
    if not text.endswith('\n'):sys.stdout.write('\n')
    print(marker+'_END')

PINNED_CHECKER_INPUTS={
    'tools/check_disk_init_boot_stack.py':('21dc285a6edaff200e0207a59ad6c95a097646c6',CANONICAL_SHA256),
    'tests/virtio_blk_legacy_support.py':('18c7dcabc9fbd29844ea570496ee3b1d55f5159e','5d7766e71206871ed1248eac88a279e4a98acc8a9e5b630f3bd7751ea271bdab'),
    'tests/test_disk_init_boot_stack.py':('10a5a071fdb0247b7edb8c72c264127f1def4f66','84ead6c52edc48ccfa2c3457051d811ce39f3d8a0ad54efbf8285827109bab6b'),
    'compatibility/disk-init-boot-stack-abi.json':('69d99ca24efd3b8eae23675a713657bfe5342869','a56f11dccf46619b02291ae567058284c8d0a8d7bd6e8bf86cc1b863d1134972')
}
def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def stack_readback(output,raw,archive,infos,selected):
    # Import only the four pinned, current checkout proof inputs; never import
    # a member from the ZIP and never load the archived ELF as executable code.
    for name,(blob,digest) in PINNED_CHECKER_INPUTS.items():
        current=(ROOT/name).read_bytes()
        assert sha(current)==digest and git_blob(current)==blob
        archived=selected_member(archive,infos,PREFIX+'inputs/'+name,output,selected)
        assert archived==current
    sys.path.insert(0,str(ROOT/'tools'))
    import check_disk_init_boot_stack as stack
    assert identity(Path(stack.__file__))['sha256']==CANONICAL_SHA256
    assert {str(path.relative_to(ROOT)) for path in stack.source_paths()}==set(PINNED_CHECKER_INPUTS)
    policy=stack.load_policy()
    assert policy['minimum_capacity_multiple']==3 and policy['additional_reserve_bytes']==4096
    objdump=Path(shutil.which('objdump') or '').resolve()
    tools_before={'python':identity(sys.executable),'objdump':identity(objdump)}
    parsed=stack.elf(raw)
    assert parsed['bits']==64 and parsed['kind']==1 and parsed['machine']==62
    text=parsed['sections']['.text']['data'];entry=parsed['symbols']['f0']
    assert entry['info']==18 and entry['section']==parsed['sections']['.text']['index']
    assert not any(row['size'] for row in parsed['sections'].values() if row['type'] in (4,9))
    assert not any(row['section']==0 and row['name'] for row in parsed['symbols'].values())
    text_path=output/'original-gate-text.bin';text_path.write_bytes(text)
    instructions=stack.decode(text,0,objdump)
    # Keep an independently rerun, identical decoder command's exact stdout.
    # Its complete decoded byte stream must equal the original decode result.
    argv=[str(objdump),'-D','-z','-w','-b','binary','-m','i386:x86-64',
        '-M','intel','--insn-width=16','--adjust-vma=0',str(text_path)]
    run=subprocess.run(argv,capture_output=True,timeout=60)
    (output/'objdump.stdout').write_bytes(run.stdout);(output/'objdump.stderr').write_bytes(run.stderr)
    write_json(output/'objdump.command.json',dict(argv=argv,returncode=run.returncode,
        stdin=None,stdout=identity(output/'objdump.stdout'),stderr=identity(output/'objdump.stderr')))
    assert run.returncode==0 and run.stderr==b'' and text_path.read_bytes()==text
    rows=[];cursor=0
    for line in run.stdout.decode('utf-8').splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match:continue
        address=int(match[1],16);octets=bytes.fromhex(match[2])
        rendered=match[3].split('#',1)[0].strip().split(None,1)
        assert address==cursor and octets and len(octets)<=15 and rendered
        ins=instructions[address]
        operands=rendered[1] if len(rendered)==2 else ''
        assert ins.raw==octets==text[address:address+len(octets)]
        assert (ins.operation,ins.operands)==(rendered[0],operands)
        rows.append(dict(address=address,raw_hex=octets.hex(),operation=ins.operation,operands=operands))
        cursor+=len(octets)
    assert cursor==len(text) and len(rows)==len(instructions)
    write_json(output/'original-decoded-instructions.json',rows)
    analyzer=stack.Analyzer(instructions,[(0,len(text))],{},-1,65536)
    bound=analyzer.function(entry['value'])
    assert bound['return_sites']>0 and not analyzer.handoff_sites
    required=3*(8+bound['bytes'])+4096
    functions=[dict(row) for _,row in sorted(analyzer.functions.items())]
    symbols={str(value):sorted(name for name,row in parsed['symbols'].items()
        if row['section']==parsed['sections']['.text']['index'] and row['value']==value)
        for value in {row['start'] for row in functions}}
    by_start={row['start']:row for row in functions}
    chain=bound['chain'];edges=[]
    for start,target in zip(chain,chain[1:]):
        choices=[edge for edge in by_start[start]['calls']
            if edge['target']==target and edge['bound']==by_start[start]['bytes']]
        assert choices
        edge=min(choices,key=lambda row:row['address'])
        edges.append(dict(caller=start,caller_symbols=symbols[str(start)],
            callee_symbols=symbols[str(target)],**edge))
    assert tools_before=={'python':identity(sys.executable),'objdump':identity(objdump)}
    assert all(sha((ROOT/name).read_bytes())==row[1] for name,row in PINNED_CHECKER_INPUTS.items())
    proof=dict(schema='heptakernel.tls-mixed-prelink-original-stack-diagnostic.v1',
        status='OBSERVED_STATIC_DIAGNOSTIC',ordinary_gate_qualified=False,
        original_assertion_satisfied=required<=65536,configured_bytes=65536,
        entry=entry['value'],transitive_bytes=bound['bytes'],caller_return_bytes=8,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,required_bytes=required,
        complete_text_bytes=len(text),complete_text_sha256=sha(text),
        original_object_bytes=len(raw),original_object_sha256=sha(raw),
        root=bound,functions=functions,function_symbols=symbols,
        deepest_proved_call_chain=chain,deepest_proved_call_edges=edges,
        path_scope='canonical static bound witness; no runtime path was executed',
        decoded_instructions=len(instructions),reachable_instructions=len(analyzer.decoded_reachable),
        trap_sites=sorted(analyzer.trap_sites),handoff_sites=[],
        original_canonical_checker=identity(Path(stack.__file__)),
        original_policy=identity(stack.POLICY),tools=tools_before,
        canonical_decode_invocations=1,retained_identical_objdump_invocations=1,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0,
        runtime_qualified=False,full_linux_acceptance='HOLD')
    write_json(output/'original-stack-diagnostic.json',proof)
    print_original('ORIGINAL_STACK_DIAGNOSTIC',(json.dumps(proof,sort_keys=True,indent=2)+'\n').encode())
    return proof

def inspect_original(output,archive_path,case):
    selected=[];original={}
    suffixes=['author-0/authoring-report.json','author-1/authoring-report.json',
        'author-0/prelink.hepta','author-1/prelink.hepta',
        'author-0/authoring-source.txt','author-1/authoring-source.txt',
        'author-0.command.json','author-0.stdout','author-0.stderr',
        'author-1.command.json','author-1.stdout','author-1.stderr',
        'compile-0.command.json','compile-0.stdout','compile-0.stderr','compiled-report.json']
    compiled_case=case['head'].startswith('646d8bb')
    if compiled_case:suffixes+=['compile-1.command.json','compile-1.stdout','compile-1.stderr','gate.o']
    with zipfile.ZipFile(archive_path) as archive:
        infos,inventory=checked_members(archive)
        write_json(output/'zip-member-inventory.json',inventory)
        for suffix in suffixes:
            original[suffix]=selected_member(archive,infos,PREFIX+suffix,output,selected)
        raw=selected_member(archive,infos,'build/tls-mixed-prelink-source/core/bootstrap-report.json',output,selected)
        bootstrap=json.loads(raw)
        assert bootstrap['schema']=='heptakernel.hia-bootstrap.v1' and bootstrap['status']=='PASS'
        assert bootstrap['native_compiler_sha256']==CORE_SHA256 and bootstrap['native_compiler_bytes']==673903
        assert PREFIX+'gate.so' not in infos
        for suffix in ('authoring-report.json','prelink.hepta','authoring-source.txt'):
            assert original['author-0/'+suffix]==original['author-1/'+suffix]
        author=json.loads(original['author-0/authoring-report.json'])
        assert author['schema']=='heptakernel.tls-mixed-prelink-authoring.v1'
        assert author['status']=='AUTHORED_NOT_COMPILED'
        source=original['author-0/prelink.hepta']
        assert author['source_bytes']==len(source) and author['source_sha256']==sha(source)
        if not compiled_case:
            assert len(source)==case['source_bytes'] and sha(source)==case['source_sha256']
        for index in range(2):
            command=json.loads(original[f'author-{index}.command.json'])
            assert command['returncode']==0 and command['stdin'] is None
            assert original[f'author-{index}.stderr']==b''
            assert json.loads(original[f'author-{index}.stdout'])==author
        commands=[]
        for index in range(2 if compiled_case else 1):
            command=json.loads(original[f'compile-{index}.command.json'])
            assert command['returncode']==(0 if compiled_case else 2)
            assert command['environment']=={'PATH':''} and len(command['argv'])==1
            assert command['stdin']=={'bytes':len(source),'sha256':sha(source)}
            for channel in ('stdout','stderr'):
                raw=original[f'compile-{index}.'+channel]
                assert command[channel]['bytes']==len(raw) and command[channel]['sha256']==sha(raw)
            assert original[f'compile-{index}.stderr']==b''
            if not compiled_case:assert original[f'compile-{index}.stdout']==b''
            commands.append(command)
            print_original('ORIGINAL_COMPILE_'+str(index)+'_COMMAND',original[f'compile-{index}.command.json'])
        compiled=json.loads(original['compiled-report.json'])
        assert compiled['schema']=='heptakernel.tls-mixed-prelink-compiled.v1' and compiled['status']=='FAIL'
        assert compiled['native_gate_executions']==compiled['provider_object_executions']==compiled['guest_executions']==0
        assert compiled['runtime_qualified'] is False and compiled['full_linux_acceptance']=='HOLD'
        compiler_matches=[row for row in inventory if row['name'].endswith('/native-compiler-rebuilt-2')]
        assert len(compiler_matches)==1
        assert compiler_matches[0]['bytes']==673903 and compiler_matches[0]['sha256']==CORE_SHA256
        print_original('ORIGINAL_AUTHOR_0_REPORT',original['author-0/authoring-report.json'])
        print_original('ORIGINAL_AUTHOR_1_REPORT',original['author-1/authoring-report.json'])
        print_original('ORIGINAL_COMPILED_FAILURE_REPORT',original['compiled-report.json'])
        print_original('ORIGINAL_HIA_SOURCE',source)
        print_original('ORIGINAL_AUTHORING_SOURCE',original['author-0/authoring-source.txt'])
        proof=None
        if compiled_case:
            assert original['compile-0.stdout']==original['compile-1.stdout']==original['gate.o']
            proof=stack_readback(output,original['gate.o'],archive,infos,selected)
            assert proof['original_assertion_satisfied'] is False
        else:
            assert PREFIX+'compile-1.command.json' not in infos and PREFIX+'gate.o' not in infos
        functions=source_inventory(source,author)
        write_json(output/'original-function-inventory.json',functions)
        write_json(output/'selected-original-members.json',selected)
        print_original('ORIGINAL_FUNCTION_INVENTORY',(json.dumps(functions,sort_keys=True,indent=2)+'\n').encode())
        return dict(original_authoring=author,original_compile_commands=commands,
            original_compiled_report=compiled,original_compiler=compiler_matches[0],
            original_function_inventory=functions,original_stack_diagnostic=proof,
            archive_regular_files=sum(not row['directory'] for row in inventory),
            archive_members=len(inventory),archive_expanded_bytes=sum(row['bytes'] for row in inventory),
            selected_original_members=selected,all_members_crc_and_sha256_read=True,
            original_source_authorings=2,original_gate_source_compiles=len(commands),
            original_native_gate_executions=0,original_provider_object_executions=0,original_guest_executions=0,
            original_compiler_internal_first_rejection='UNKNOWN' if not compiled_case else 'NOT_APPLICABLE')

def source_rows():
    names={'tools/diagnose_tls_mixed_prelink_artifact.py',
        '.github/workflows/tls-mixed-prelink-artifact-readback.yml',
        'docs/tls-mixed-prelink-original-artifact-diagnostic.md',*PINNED_CHECKER_INPUTS}
    rows={}
    for name in sorted(names):
        raw=(ROOT/name).read_bytes();rows[name]=dict(identity(ROOT/name),git_blob_sha=git_blob(raw))
        if name in PINNED_CHECKER_INPUTS:
            assert (rows[name]['git_blob_sha'],rows[name]['sha256'])==PINNED_CHECKER_INPUTS[name]
    return rows

def diagnose(output,case_name):
    case=CASES[case_name]
    assert os.environ.get('GITHUB_REPOSITORY')==REPOSITORY
    token=os.environ.get('GH_TOKEN');assert token and '\n' not in token and '\r' not in token
    output=Path(output).resolve();assert output.is_relative_to(ROOT/'build')
    output.mkdir(parents=True,exist_ok=False)
    sources=source_rows()
    for name in sources:
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/name).read_bytes())
    result=dict(schema=SCHEMA,status='STARTED',case=case_name,
        diagnostic_source_commit=os.environ['GITHUB_SHA'],original_source_commit=case['head'],
        original_run_id=case['run'],original_job_id=case['job'],original_artifact_id=case['artifact'],
        original_observed_failure=case['failure'],new_compiler_invocations=0,new_native_subject_entries=0,
        new_guest_executions=0,new_fault_executions=0,new_protected_memory_probes=0,
        new_modified_machine_code_executions=0,runtime_qualified=False,
        mixed_graph_admitted=False,full_linux_acceptance='HOLD',source_inputs=sources)
    write_json(output/'report.json',result)
    try:
        run=metadata(f'/repos/{REPOSITORY}/actions/runs/{case["run"]}',token,output/'api-original-run.json',case)
        job=metadata(f'/repos/{REPOSITORY}/actions/jobs/{case["job"]}',token,output/'api-original-job.json',case)
        artifact=metadata(f'/repos/{REPOSITORY}/actions/artifacts/{case["artifact"]}',token,output/'api-original-artifact.json',case)
        assert run['id']==case['run'] and run['head_sha']==case['head'] and run['run_attempt']==1
        assert run['status']=='completed' and run['conclusion']=='failure'
        assert job['id']==case['job'] and job['run_id']==case['run']
        assert job['status']=='completed' and job['conclusion']=='failure'
        by_number={step['number']:step for step in job['steps']}
        assert by_number[7]['conclusion']=='success' and by_number[8]['conclusion']=='failure'
        assert by_number[8]['name']=='Author twice and compile the ordinary verifier twice without loading it'
        assert by_number[9]['conclusion']=='skipped' and by_number[10]['conclusion']=='success'
        assert artifact['id']==case['artifact'] and not artifact['expired']
        assert artifact['name']=='native-hia-tls-mixed-prelink-source-'+case['head']
        assert artifact['size_in_bytes']==case['archive_bytes'] and artifact['digest']=='sha256:'+case['archive_sha256']
        assert artifact['workflow_run']['id']==case['run'] and artifact['workflow_run']['head_sha']==case['head']
        archive_path=output/'original-artifact.zip';transport=download(token,archive_path,case)
        original=inspect_original(output,archive_path,case)
        assert source_rows()==sources
        for name in sources:assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
        assert identity(archive_path)['sha256']==case['archive_sha256']
        result.update(status='PASS',scope='readback of original failure; diagnostic PASS is not gate qualification',
            archive=identity(archive_path),download_transport=transport,**original)
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
        print('TLS_MIXED_PRELINK_ORIGINAL_ARTIFACT_RECEIPT_BEGIN')
        print(json.dumps(result,sort_keys=True))
        print('TLS_MIXED_PRELINK_ORIGINAL_ARTIFACT_RECEIPT_END')
        return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));write_json(output/'report.json',result);raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--case',required=True,choices=tuple(CASES))
    parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args();diagnose(args.output,args.case)

if __name__=='__main__':main()
