#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read the fourth task-pair failure and run only its source-bound Python transition."""
from __future__ import annotations
import argparse,hashlib,importlib,io,json,os,re,stat,struct,sys,urllib.error,urllib.parse,urllib.request,zipfile
from pathlib import Path,PurePosixPath
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
REPOSITORY='TrillionniumFoundation/HeptaKernel'
HEAD='88252d53af14f0663251b775488cfede2f0b786e'
RUN=49424257729
JOB=152132355119
ARTIFACT=16827180001
ARCHIVE_BYTES=74106373
ARCHIVE_SHA256='390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719'
SCHEMA='heptakernel.task-pair-trace-artifact-diagnostic.v1'
IMAGE_SHA256='42079f631b06d6af041debe729548bc89fd73de137ae5e7065524fc40b21441b'
PREPARED_SHA256='54e0b15c5d35c857ce3d75990f3a5844eb08387ac46da03f782adef861cd0b69'
ORIGINAL_ROOT='/__w/HeptaKernel/HeptaKernel/'
TRACE_BYTES,TRACE_LIMIT=11136,16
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
    assert sum(not item.is_dir() for item in infos)==4252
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


def safe_relative(name):
    path=PurePosixPath(name)
    assert name and not path.is_absolute() and '..' not in path.parts and '\\' not in name and '\x00' not in name
    assert str(path)==name
    return path
def original_member(row):
    path=row['path'];assert isinstance(path,str) and path.startswith(ORIGINAL_ROOT)
    name=path[len(ORIGINAL_ROOT):];safe_relative(name)
    return name
def checked_original_file(archive,infos,row,output,selected):
    name=original_member(row);raw,receipt=selected_member(archive,infos,name,output)
    assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],('original file identity',name)
    selected.append(receipt)
    return raw,receipt
def execution_forbidden(event,args):
    # Importing the original pure-Python oracle defines functions; it must
    # never invoke its subprocess-backed disassembler or any native subject.
    if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn',
                 'os.fork','os.forkpty','ctypes.dlopen','ctypes.dlsym'):
        raise AssertionError(('diagnostic execution forbidden',event))
def bind_original_sources(output,archive,infos,report,selected):
    image_raw,image_row=selected_member(archive,infos,'build/task-pair-normal-images/report.json',output)
    selected.append(image_row)
    assert len(image_raw)==4592302 and sha(image_raw)==IMAGE_SHA256
    assert report['image_report']['path']==ORIGINAL_ROOT+image_row['member']
    assert report['image_report']['bytes']==len(image_raw)
    built=json.loads(image_raw)
    assert built['schema']=='heptakernel.task-pair-normal-guest-image.v1' and built['status']=='STATIC_PROVED'
    assert len(built['images'])==8 and len(built['source_inputs'])==203
    prepared_raw,prepared_row=selected_member(archive,infos,'build/task-pair-normal-prepared/report.json',output)
    selected.append(prepared_row)
    assert len(prepared_raw)==114084 and sha(prepared_raw)==PREPARED_SHA256
    prepared=json.loads(prepared_raw)
    assert prepared['schema']=='heptakernel.task-pair-normal-guest-prepared-observation.v1'
    assert prepared['status']=='PREPARED' and prepared['model_cases']==8
    assert prepared['guest_executions']==prepared['actual_owner_entry_calls']==0
    assert prepared['image_report']==report['image_report']
    sources=prepared['source_inputs']
    assert len(sources)==208 and report['source_inputs']==sources
    assert set(built['source_inputs'])<=set(sources)
    bound={}
    for name,row in sorted(sources.items()):
        safe_relative(name)
        assert row['path']==ORIGINAL_ROOT+name
        current=(ROOT/name).read_bytes()
        assert len(current)==row['bytes'] and sha(current)==row['sha256'],('same original source required',name)
        member='build/task-pair-normal-prepared/inputs/'+name
        raw,saved=selected_member(archive,infos,member,output);selected.append(saved)
        assert raw==current,('original source snapshot differs',name)
        if name in built['source_inputs']:
            assert built['source_inputs'][name]==row
            earlier,earlier_row=selected_member(archive,infos,'build/task-pair-normal-images/inputs/'+name,output)
            selected.append(earlier_row)
            assert earlier==current
        bound[name]=dict(bytes=len(current),sha256=sha(current),
            git_blob_sha1=hashlib.sha1(b'blob '+str(len(current)).encode()+b'\0'+current).hexdigest(),
            original_path=row['path'],original_snapshot=member)
    # Only after all 208 current files and 411 original snapshots agree do we
    # import the current checkout's byte-identical, previously reviewed Python.
    sys.addaudithook(execution_forbidden)
    sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
    oracle=importlib.import_module('task_pair_normal_oracle')
    elf_support=importlib.import_module('virtio_blk_legacy_support')
    modules={}
    for module in (oracle,oracle.decode_engine,elf_support):
        path=Path(module.__file__).resolve();name=str(path.relative_to(ROOT))
        assert name in bound
        raw=path.read_bytes();assert len(raw)==bound[name]['bytes'] and sha(raw)==bound[name]['sha256']
        modules[name]=dict(bytes=len(raw),sha256=sha(raw),git_blob_sha1=bound[name]['git_blob_sha1'])
    assert oracle.TRACE_BYTES==TRACE_BYTES and oracle.TRACE_LIMIT==TRACE_LIMIT
    result=dict(original_source_commit=HEAD,source_files=208,image_source_files=203,
        original_snapshot_files=411,all_original_snapshot_and_current_bytes_equal=True,
        sources=bound,imported_pure_python_modules=modules,
        same_source_transition_only=True,history_or_user_disassembler_called=False)
    write_json(output/'original-source-binding.json',result)
    return built,prepared,oracle,elf_support,result
def reread_original_sources(binding):
    for name,row in binding['sources'].items():
        raw=(ROOT/name).read_bytes()
        assert len(raw)==row['bytes'] and sha(raw)==row['sha256'],('source changed during diagnostic',name)
def byte_differences(reference,observed,*,offset=0):
    assert len(reference)==len(observed)
    rows=[dict(offset=offset+i,reference=f'{a:02x}',observed=f'{b:02x}')
          for i,(a,b) in enumerate(zip(reference,observed,strict=True)) if a!=b]
    return dict(bytes=len(reference),reference_sha256=sha(reference),observed_sha256=sha(observed),
        equal=not rows,different_bytes=len(rows),first_different_offset=None if not rows else rows[0]['offset'],
        differences=rows)
def u64_words(raw,names):
    assert len(raw)==8*len(names)
    return {name:f'0x{value:016x}' for name,value in zip(names,struct.unpack('<'+'Q'*len(names),raw),strict=True)}
def region_differences(reference,observed):
    regions=(('header',0,64),('raw_before',64,224),('authority_before',224,1504),
        ('parent_page_before',1504,5600),('raw_after',5600,5760),
        ('authority_after',5760,7040),('parent_page_after',7040,11136))
    assert len(reference)==len(observed)==TRACE_BYTES
    return {name:byte_differences(reference[lo:hi],observed[lo:hi],offset=lo)
            for name,lo,hi in regions}
def artifact_bytes(output,relative,raw):
    path=output/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)
    return identity(path)

def inspect_trace(output,archive,infos,attempt,directory,selected,built,prepared,oracle,elf_support,binding):
    matches=[row for row in built['images'] if row['case']==attempt['case']]
    assert len(matches)==1
    image=matches[0]
    assert image['executable_binding']['linked']==attempt['linked']
    assert image['executable_binding']['image']==attempt['image']
    linked_raw,linked_row=checked_original_file(archive,infos,attempt['linked'],output,selected)
    image_raw,image_row=checked_original_file(archive,infos,attempt['image'],output,selected)
    parsed=elf_support.elf(linked_raw);converted=elf_support.elf(image_raw)
    assert (parsed['bits'],parsed['kind'],parsed['machine'])==(64,2,62)
    assert (converted['bits'],converted['kind'],converted['machine'])==(32,2,3)
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    key=attempt['board']+'-'+attempt['case']['name']
    kernel=(output/'selected-members'/directory/'kernel.bin').read_bytes()
    base=attempt['dumps']['kernel']['address']
    assert base==symbols['__kernel_start']
    assert base+len(kernel)==symbols['__kernel_end']
    def live(address,count):
        assert base<=address<=address+count<=base+len(kernel)
        return kernel[address-base:address-base+count]
    def fixed(name,count):
        return elf_support.section_bytes_at(parsed,symbols[name],count)
    trace_address=symbols['task_pair_trace']
    assert symbols['task_pair_trace_end']-trace_address==TRACE_BYTES*TRACE_LIMIT
    trace=live(trace_address,TRACE_BYTES*TRACE_LIMIT)
    trace_file=artifact_bytes(output,'trace/'+key+'/complete-trace.bin',trace)
    counter_bytes=live(symbols['task_pair_trace_count'],8)
    counter=struct.unpack('<Q',counter_bytes)[0]
    counter_file=artifact_bytes(output,'trace/'+key+'/trace-counter.bin',counter_bytes)
    config=fixed('task_pair_config',128);frames=fixed('task_pair_initial_frames',320)
    config_file=artifact_bytes(output,'trace/'+key+'/linked-config.bin',config)
    frames_file=artifact_bytes(output,'trace/'+key+'/linked-initial-frames.bin',frames)
    user_size=symbols['pit_cpl3_user_end']-symbols['pit_cpl3_user_a']
    assert 0<user_size<=4096
    user_raw=fixed('pit_cpl3_user_a',user_size)
    user_file=artifact_bytes(output,'trace/'+key+'/linked-user-program.bin',user_raw)
    user_dump=(output/'selected-members'/directory/'user.bin').read_bytes()
    assert len(user_raw)==len(user_dump)
    model_member='build/task-pair-normal-prepared/'+attempt['case']['name']+'.model.json'
    model_rows=[row for row in prepared['models'] if original_member(row)==model_member]
    assert len(model_rows)==1
    model_raw,model_file=checked_original_file(archive,infos,model_rows[0],output,selected)
    model=json.loads(model_raw)
    assert model['case']==attempt['case'] and 0<len(model['rows'])<=TRACE_LIMIT
    expected_names=['nohang','irq']+(['yield','wait','child_exit','repeat','parent_exit']
        if attempt['case']['wait_before_exit'] else ['child_exit','wait','repeat','parent_exit'])
    assert [row['event'] for row in model['rows']]==expected_names
    assert [row['index'] for row in model['rows']]==list(range(len(expected_names)))
    header_names=('kind','cr3_before','entry_rsp','current_before','action',
                  'current_after','runnable_after','cr3_after')
    rows=[];model_calls=0;model_refusals=0
    previous=None
    for index,saved in enumerate(model['rows']):
        observed=trace[index*TRACE_BYTES:(index+1)*TRACE_BYTES]
        reference=bytes.fromhex(saved['expected_row_hex']);assert len(reference)==TRACE_BYTES
        raw=observed[64:224];before=observed[224:1504];page=observed[1504:5600]
        kind=struct.unpack_from('<Q',observed,0)[0]
        actual_words=u64_words(raw,oracle.REGISTERS)
        reference_words=u64_words(reference[64:224],oracle.REGISTERS)
        row=dict(index=index,event=saved['event'],
            actual_header=u64_words(observed[:64],header_names),
            unhinted_prepared_header=u64_words(reference[:64],header_names),
            actual_raw_registers=actual_words,unhinted_prepared_raw_registers=reference_words,
            raw_register_differences={name:dict(unhinted_prepared=reference_words[name],observed=actual_words[name])
                for name in oracle.REGISTERS if reference_words[name]!=actual_words[name]},
            original_raw_frame_preserved=observed[64:224]==observed[5600:5760],
            unhinted_prepared_reference_is_actual_RIP_hinted_history_expected=False,
            actual_user_instruction_history_recomputed=False,
            unhinted_prepared_differences=region_differences(reference,observed),
            complete_observed_row=artifact_bytes(output,'trace/'+key+f'/row-{index:02d}.bin',observed),
            complete_unhinted_prepared_row=artifact_bytes(output,'trace/'+key+f'/row-{index:02d}-unhinted-prepared.bin',reference))
        if previous is not None:
            row['authority_between_actual_adjacent_calls']=byte_differences(previous[5760:7040],before)
            row['parent_page_between_actual_adjacent_calls']=byte_differences(previous[7040:11136],page)
        model_calls+=1
        try:
            action,after,page_after,imports=oracle.transition(kind,raw,before,page)
            assert type(action) is int and len(after)==1280 and len(page_after)==4096
            current=oracle.word(before,24);assert current in (0,1)
            root=oracle.word(config,48+8*current)
            entry_rsp=symbols['task_pair_irq_top' if kind else 'task_pair_syscall_top']-160
            header=oracle.words(kind,root,entry_rsp,current,action,oracle.word(after,24),oracle.word(after,32),root)
            predicted=header+raw+before+page+raw+after+page_after
            assert len(predicted)==TRACE_BYTES
            diff=region_differences(predicted,observed)
            row['transition_from_observed_inputs']=dict(status='COMPUTED',kind=f'0x{kind:016x}',
                action=f'0x{action:016x}',modeled_imports=imports,
                modeled_imports_are_not_observed_provider_entries=True,
                input_raw_and_before_roots_are_supplied_not_independently_proved=True,
                complete_transition_record_equal=predicted==observed,
                differences=diff,
                complete_model_row=artifact_bytes(output,'trace/'+key+f'/row-{index:02d}-transition.bin',predicted))
        except AssertionError as error:
            model_refusals+=1
            row['transition_from_observed_inputs']=dict(status='MODEL_REFUSAL',error=repr(error),
                input_raw_and_before_roots_are_supplied_not_independently_proved=True)
        rows.append(row);previous=observed
        print('ORIGINAL_TRACE_ROW_DIFFERENCES '+json.dumps(row,ensure_ascii=True,sort_keys=True))
        if saved['event']=='irq':
            print('ORIGINAL_COMPLETE_IRQ_ROW '+json.dumps(dict(
                case=attempt['case']['name'],board=attempt['board'],index=index,
                complete_original_row_hex=observed.hex(),
                complete_unhinted_prepared_row_hex=reference.hex(),
                original_row_sha256=sha(observed),unhinted_prepared_row_sha256=sha(reference),
                unhinted_prepared_row_is_actual_history_expected=False),sort_keys=True))
    readonly_sections=[]
    for name,section in sorted(parsed['sections'].items()):
        if section['type']==8 or not section['size'] or not section['flags']&2 or section['flags']&1:continue
        actual=live(section['address'],section['size'])
        readonly_sections.append(dict(name=name,address=f"0x{section['address']:016x}",
            bytes=section['size'],linked_sha256=sha(section['data']),observed_sha256=sha(actual),
            equal=actual==section['data']))
    reread_original_sources(binding)
    result=dict(case=attempt['case'],board=attempt['board'],
        linked_elf=linked_row,multiboot_elf=image_row,linked_ELF_read_as_data_only=True,
        prepared_model=model_file,prepared_model_is_unhinted_reference=True,
        complete_trace=trace_file,trace_address=f'0x{trace_address:016x}',
        trace_reservation_bytes=len(trace),trace_counter_file=counter_file,
        raw_trace_counter=f'0x{counter:016x}',raw_counter_is_not_qualified_owner_count=True,
        occupied_rows=[i for i in range(TRACE_LIMIT) if any(trace[i*TRACE_BYTES:(i+1)*TRACE_BYTES])],
        tail_after_prepared_rows_is_zero=not any(trace[len(model['rows'])*TRACE_BYTES:]),
        linked_config=config_file,linked_initial_frames=frames_file,linked_user_program=user_file,
        original_user_program_dump_equal=user_raw==user_dump,
        original_config_bytes_equal=live(symbols['task_pair_config'],128)==config,
        original_readonly_sections=readonly_sections,
        original_entry_points={name:f'0x{symbols[name]:016x}' for name in
            ('__kernel_start','__kernel_end','task_pair_trace','task_pair_trace_end',
             'task_pair_trace_count','task_pair_irq_top','task_pair_syscall_top',
             'pit_cpl3_user_a','pit_cpl3_user_b','pit_cpl3_user_end')},
        linked_initial_RIP_values=[f'0x{struct.unpack_from("<Q",frames,at)[0]:016x}' for at in (120,280)],
        rows=rows,new_pure_python_transition_calls=model_calls,
        pure_python_transition_refusals=model_refusals,
        actual_history_comparison_reexecuted=False,strict_history_assertion_unchanged=True,
        original_owner_entry_count_remains_unknown=True,
        complete_trace_runtime_qualification=False)
    write_json(output/'trace'/key/'report.json',result)
    print('ORIGINAL_TRACE_DIAGNOSTIC_SUMMARY '+json.dumps({name:result[name] for name in (
        'case','board','complete_trace','trace_reservation_bytes','raw_trace_counter','occupied_rows',
        'tail_after_prepared_rows_is_zero','original_user_program_dump_equal',
        'original_config_bytes_equal','original_readonly_sections','new_pure_python_transition_calls',
        'pure_python_transition_refusals','actual_history_comparison_reexecuted',
        'strict_history_assertion_unchanged','original_owner_entry_count_remains_unknown')},sort_keys=True))
    return result

def inspect_original(output,archive_path):
    selected=[];attempts=[];registers=[];captures=[];traces=[]
    with zipfile.ZipFile(archive_path) as archive:
        infos,inventory=checked_members(archive)
        write_json(output/'zip-member-inventory.json',inventory)
        name=PREFIX+'report.json';raw,record=selected_member(archive,infos,name,output)
        selected.append(record);report=json.loads(raw)
        assert report['schema']=='heptakernel.task-pair-normal-guest.v1' and report['status']=='FAIL'
        assert report['image_report']['sha256']==IMAGE_SHA256
        assert report['qemu']['sha256']=='d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067'
        assert report['bounded_task_pair_runtime_qualified'] is report['runtime_qualified'] is False
        assert report['default_wait4_qualified'] is False
        built,prepared,oracle,elf_support,binding=bind_original_sources(output,archive,infos,report,selected)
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
            traces.append(inspect_trace(output,archive,infos,attempt,directory,selected,
                built,prepared,oracle,elf_support,binding))
            print('ORIGINAL_ATTEMPT '+json.dumps(attempt,ensure_ascii=True,sort_keys=True))
            attempts.append(dict(member=attempt_name,case=attempt['case'],board=attempt['board'],
                original_status=attempt['status'],original_guest_executions=attempt['guest_executions'],
                original_owner_entries_observed=attempt['owner_entries_observed'],
                original_error=attempt.get('error'),files=files,absent_members=absent))
    assert registers and sum(row['original_guest_executions'] for row in attempts)==report['guest_executions']
    assert report['partial_owner_entry_count_unknown'] is True and report['actual_owner_entry_calls'] is None
    assert len({row['member'] for row in selected})==len(selected)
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
        original_register_persistence=captures,original_trace_diagnostics=traces,
        original_source_binding=binding,
        new_pure_python_transition_calls=sum(row['new_pure_python_transition_calls'] for row in traces),
        pure_python_transition_refusals=sum(row['pure_python_transition_refusals'] for row in traces),
        original_source_files=208,original_snapshot_files=411,
        strict_history_assertion_unchanged=True,actual_history_comparison_reexecuted=False,
        trace_diagnostic_summaries=[dict(case=row['case'],board=row['board'],
            complete_trace=row['complete_trace'],raw_trace_counter=row['raw_trace_counter'],
            raw_counter_is_not_qualified_owner_count=True,
            new_pure_python_transition_calls=row['new_pure_python_transition_calls'],
            pure_python_transition_refusals=row['pure_python_transition_refusals']) for row in traces],
        archive_regular_files=4252,selected_original_members=len(selected),
        unselected_members_decompressed=False)

def source_rows():
    names=('tools/diagnose_task_pair_trace_artifact.py',
        '.github/workflows/task-pair-trace-readback.yml',
        'docs/task-pair-original-trace-diagnostic.md')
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
        result.update(status='PASS',scope='exact original artifact and same-source pure Python transitions; no native or guest execution qualification',
            archive=identity(archive_path),download_transport=transport,**original)
        result['output_files']={str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}
        write_json(output/'report.json',result)
        print('TASK_PAIR_TRACE_ARTIFACT_RECEIPT_BEGIN')
        print(json.dumps({key:result[key] for key in ('schema','status','original_source_commit',
            'original_run_id','original_job_id','original_artifact_id','archive',
            'original_started_guest_executions','original_completed_owner_entry_calls',
            'original_actual_owner_entry_calls','original_partial_owner_entry_count_unknown',
            'archive_regular_files','selected_original_members','original_register_responses',
            'original_register_persistence','trace_diagnostic_summaries',
            'original_source_files','original_snapshot_files','new_pure_python_transition_calls',
            'pure_python_transition_refusals','strict_history_assertion_unchanged',
            'actual_history_comparison_reexecuted',
            'new_compiler_invocations','new_native_subject_entries','new_guest_executions',
            'runtime_qualified','bounded_task_pair_runtime_qualified','default_wait4_qualified')},sort_keys=True))
        print('TASK_PAIR_TRACE_ARTIFACT_RECEIPT_END')
        return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));write_json(output/'report.json',result);raise
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True,type=Path)
    args=parser.parse_args();diagnose(args.output)
if __name__=='__main__':main()
