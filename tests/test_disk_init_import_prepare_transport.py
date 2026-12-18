#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Execute the original snapshot guard and import handoff in an ordinary PIE."""
from __future__ import annotations
import argparse,gzip,json,os,platform,secrets,shutil,struct,subprocess,sys,time,hashlib
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Import-preparation transport checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_import_prepare_build_support as native
import hia_object_snapshot as custody
ASM=ROOT/'arch/x86_64/disk_init_boot.S'
HARNESS=ROOT/'tests/fixtures/disk_init_import_prepare_transport.c'
MASK=(1<<64)-1
GUARD=b'\x6b'*32
COUNTERS=(0,1,2,255,256,65535,65536,0x7fffffff,0xffffffff,1<<32,
          (1<<32)+1,(1<<63)-1,1<<63,MASK-2,MASK-1,MASK)
UPSTREAM_STATUSES=(1<<32,0,1,0xffffffff,1<<48,1<<63,MASK-21,MASK,0)
DIRTY_SEEDS=4
ATTEMPT_COUNT=len(COUNTERS)*DIRTY_SEEDS*len(UPSTREAM_STATUSES)
PRESERVED=((0,16),(24,32),(64,448))
SCALARS=('result','entry_rsp','call_rsp','return_rsp','exit_rsp','import_admitted',
         'fatal_calls','fatal_status','runtime_address','reuse','upstream_status')
sha,identity,elf=native.sha,native.identity,native.elf

def word(raw,offset):
    return struct.unpack_from('<Q',raw,offset)[0]

def put(raw,offset,value):
    struct.pack_into('<Q',raw,offset,value&MASK)

def prediction(runtime,upstream_status):
    """Independent complete-root oracle for the admitted ordinary call."""
    assert len(runtime)==512 and 0<=upstream_status<=MASK
    if upstream_status:
        return upstream_status,bytes(runtime)
    after=bytearray(runtime)
    put(after,16,4)
    put(after,56,word(runtime,56)+1)
    return 0,bytes(after)

def planned_cases(seed):
    assert len(seed)==32 and len(COUNTERS)==len(set(COUNTERS))==16
    assert len(UPSTREAM_STATUSES)==9 and UPSTREAM_STATUSES.count(0)==2
    rows=[]
    for counter in COUNTERS:
        for dirty_seed in range(DIRTY_SEEDS):
            name=f'counter-{counter}-seed-{dirty_seed}'
            runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(512))
            put(runtime,16,0xfedcba9876543200|dirty_seed)
            put(runtime,56,counter)
            for sequence_index,status in enumerate(UPSTREAM_STATUSES):
                rows.append(dict(name=f'{name}-attempt-{sequence_index}',counter=counter,
                    dirty_seed=dirty_seed,sequence_index=sequence_index,reuse=int(sequence_index!=0),
                    upstream_status=status,runtime=bytes(runtime)))
                _,runtime=prediction(runtime,status)
    assert len(rows)==ATTEMPT_COUNT
    assert len({row['name'] for row in rows})==ATTEMPT_COUNT
    return rows

def production_fragment(raw):
    source=raw.decode('utf-8')
    first='snapshot_call_return:\n';last='import_arguments_site:\n'
    assert source.count(first)==source.count(last)==1
    start=source.index(first);end=source.index(last,start)
    fragment=source[start:end]
    assert fragment.startswith(first+'    testq %rax,%rax\n    jne fatal_status\n')
    assert fragment.count('call native_disk_init_import_prepare')==1
    assert fragment.count('    testq %rax,%rax\n    jne fatal_status\n')==2
    assert 'snapshot_guard_return:\nimport_prepare_arguments_site:\n' in fragment
    assert 'import_prepare_call_return:\n    testq %rax,%rax\n    jne fatal_status\n' in fragment
    assert fragment.endswith('import_prepare_guard_return:\n')
    return fragment

def assembly_fixture(fragment):
    # These declarations and host prologue/epilogues are outside the copied span.
    globals_=('import_prepare_transport_invoke','snapshot_call_return','snapshot_guard_return',
        'import_prepare_arguments_site','import_prepare_call_site','import_prepare_call_return',
        'import_prepare_guard_return','import_arguments_site','fatal_status',
        'transport_runtime_backing','runtime_state','exec_fetch_context','exec_fetch_context_end',
        'transport_entry_rsp','transport_call_rsp','transport_return_rsp','transport_exit_rsp',
        'transport_admitted','transport_fatal','transport_fatal_status')
    prefix='''/* Ordinary host wrapper; the production fragment below is verbatim. */
.section .text,"ax",@progbits
.balign 16
'''+''.join('.global '+name+'\n' for name in globals_)+'''.type import_prepare_transport_invoke,@function
import_prepare_transport_invoke:
    movq %rsp,transport_entry_rsp(%rip)
    pushq %rbp
    movq %rsp,transport_call_rsp(%rip)
    movq %rdi,%rax
'''
    suffix='''import_arguments_site:
    /* Record entry to the successor, returning before the original import. */
    incq transport_admitted(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
    /* Preserve both production near-JNE encodings. */
    .fill 256,1,0x90
fatal_status:
    movq %rax,transport_fatal_status(%rip)
    incq transport_fatal(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
.size import_prepare_transport_invoke,.-import_prepare_transport_invoke
.section .data,"aw",@progbits
.balign 16
transport_runtime_backing:
    .fill 32,1,0x6b
runtime_state:
exec_fetch_context:
    .fill 512,1,0
exec_fetch_context_end:
    .fill 32,1,0x6b
.section .bss,"aw",@nobits
.balign 8
'''
    for name in ('transport_entry_rsp','transport_call_rsp','transport_return_rsp','transport_exit_rsp',
                 'transport_admitted','transport_fatal','transport_fatal_status'):
        suffix+=name+': .skip 8\n'
    suffix+='.section .note.GNU-stack,"",@progbits\n'
    result=prefix+fragment+suffix
    assert result[len(prefix):len(prefix)+len(fragment)]==fragment and result.count(fragment)==1
    return result

def bytes_at(parsed,address,size):
    return native.prior.fetch.disk.block.section_bytes_at(parsed,address,size)

def bind_transport(path):
    raw=Path(path).read_bytes()
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',raw,16)[0]==3
    parsed=elf(raw);symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    start=symbols['snapshot_call_return'];site=symbols['import_prepare_arguments_site']
    called=symbols['import_prepare_call_site'];returned=symbols['import_prepare_call_return']
    successor=symbols['import_arguments_site'];fatal=symbols['fatal_status']
    runtime=symbols['exec_fetch_context']
    assert runtime==symbols['runtime_state']==symbols['transport_runtime_backing']+32
    assert symbols['exec_fetch_context_end']==runtime+512 and runtime%16==0
    upstream=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',fatal-(start+9))
    assert site==start+9==symbols['snapshot_guard_return']
    arguments=b'\x48\x8d\x3d'+struct.pack('<i',runtime-(site+7))+b'\xbe'+struct.pack('<I',512)
    assert len(arguments)==12 and called==site+12 and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORT]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',fatal-(returned+9))
    assert returned+9==successor==symbols['import_prepare_guard_return']
    expected=upstream+arguments+call+guard
    assert len(expected)==35 and bytes_at(parsed,start,35)==expected
    def store_rsp(at,name):
        return b'\x48\x89\x25'+struct.pack('<i',symbols[name]-(at+7))
    entry=symbols['import_prepare_transport_invoke']
    prefix=store_rsp(entry,'transport_entry_rsp')+b'\x55'+store_rsp(entry+8,'transport_call_rsp')+b'\x48\x89\xf8'
    assert start==entry+len(prefix) and len(prefix)==18
    assert bytes_at(parsed,entry,len(prefix))==prefix
    normal=b'\x48\xff\x05'+struct.pack('<i',symbols['transport_admitted']-(successor+7))
    normal+=store_rsp(successor+7,'transport_return_rsp')+b'\x5d'
    normal+=store_rsp(successor+15,'transport_exit_rsp')+b'\xc3'
    assert len(normal)==23 and bytes_at(parsed,successor,23)==normal
    assert fatal==successor+23+256 and bytes_at(parsed,successor+23,256)==b'\x90'*256
    refusal=b'\x48\x89\x05'+struct.pack('<i',symbols['transport_fatal_status']-(fatal+7))
    refusal+=b'\x48\xff\x05'+struct.pack('<i',symbols['transport_fatal']-(fatal+14))
    refusal+=store_rsp(fatal+14,'transport_return_rsp')+b'\x5d'
    refusal+=store_rsp(fatal+22,'transport_exit_rsp')+b'\xc3'
    assert len(refusal)==30 and bytes_at(parsed,fatal,30)==refusal
    return dict(executable=identity(path),pie=True,start=start,site=site,call_site=called,
        call_return=returned,successor=successor,native_export=native.EXPORT,
        native_address=symbols[native.EXPORT],runtime_address=runtime,root_bytes=[512],machine_argument_words=2,
        snapshot_call_return=start,snapshot_guard_return=site,
        import_prepare_arguments_site=site,import_prepare_call_site=called,
        import_prepare_call_return=returned,import_prepare_guard_return=successor,
        import_arguments_site=successor,snapshot_status_guard_bytes_hex=upstream.hex(),
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        owner_transport_bytes_hex=(arguments+call+guard).hex(),owner_transport_bytes=26,
        transport_bytes_hex=expected.hex(),transport_bytes=35,status_bits=64,snapshot_status_bits=64,
        host_prefix_bytes_hex=prefix.hex(),host_success_bytes_hex=normal.hex(),host_refusal_bytes_hex=refusal.hex(),
        host_outer_stack_adjustment_bytes=8,production_snapshot_invoked=False,production_import_invoked=False,
        snapshot_status_from_saved_input=True,import_successor_returns_before_argument_setup=True,
        sole_native_call_on_zero_upstream_path=True,nonzero_upstream_path_has_no_native_call=True)

def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve(),HARNESS,ASM,Path(custody.__file__).resolve()})

def make_input(cases,native_text,export_offset,transport):
    raw=bytearray(b'H97TIN01'+struct.pack('<4Q',len(cases),len(native_text),export_offset,len(transport)))
    raw+=native_text;raw+=transport
    for row in cases:raw+=struct.pack('<2Q',row['reuse'],row['upstream_status'])+row['runtime']
    return bytes(raw)

def parse_input(raw,native_text,export_offset,transport):
    assert raw[:8]==b'H97TIN01'
    count,text_bytes,offset,transport_bytes=struct.unpack_from('<4Q',raw,8)
    assert (count,text_bytes,offset,transport_bytes)==(ATTEMPT_COUNT,len(native_text),export_offset,35)
    cursor=40
    assert raw[cursor:cursor+text_bytes]==native_text;cursor+=text_bytes
    assert raw[cursor:cursor+transport_bytes]==transport;cursor+=transport_bytes
    rows=[]
    for index in range(count):
        reuse,status=struct.unpack_from('<2Q',raw,cursor);cursor+=16
        runtime=raw[cursor:cursor+512];cursor+=512
        assert len(runtime)==512 and reuse==int(index%len(UPSTREAM_STATUSES)!=0)
        rows.append(dict(reuse=reuse,upstream_status=status,runtime=runtime))
    assert cursor==len(raw)
    return rows

def parse_output(raw):
    assert raw[:8]==b'H97TOU01' and struct.unpack_from('<Q',raw,8)[0]==ATTEMPT_COUNT
    cursor=16;rows=[]
    for _ in range(ATTEMPT_COUNT):
        values=struct.unpack_from('<11Q',raw,cursor);cursor+=88
        runtime=raw[cursor:cursor+576];cursor+=576
        assert len(runtime)==576
        rows.append(dict(zip(SCALARS,values),runtime_guarded=runtime))
    assert cursor==len(raw)
    return rows

def validate_observation(before,after,previous):
    result,expected=prediction(before['runtime'],before['upstream_status'])
    entered=int(before['upstream_status']==0)
    assert after['result']==result and after['upstream_status']==before['upstream_status']
    assert after['import_admitted']==entered and after['fatal_calls']==1-entered
    assert after['fatal_status']==before['upstream_status']
    assert after['runtime_guarded']==GUARD+expected+GUARD
    assert after['entry_rsp']==after['exit_rsp']
    assert after['call_rsp']==after['return_rsp']==after['entry_rsp']-8
    assert after['entry_rsp']%16==8 and after['call_rsp']%16==0
    assert after['runtime_address']%16==0 and after['reuse']==before['reuse']
    if before['reuse']:
        assert previous is not None and previous['runtime_guarded']==GUARD+before['runtime']+GUARD
        assert previous['runtime_address']==after['runtime_address']
    if entered:
        for at,size in PRESERVED:assert expected[at:at+size]==before['runtime'][at:at+size]
    else:
        assert expected==before['runtime']

def replay_trace(path,planned):
    counts=dict(transport_attempts=0,native_entries=0,import_admissions=0,upstream_refusals=0,
        native_refusals=0,repeated_root_attempts=0,repeated_native_entries=0,
        upstream_high_word_refusals=0,upstream_high_only_refusals=0)
    previous=None
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for index,line in enumerate(stream):
            row=json.loads(line);case=planned[index]
            before=dict(reuse=row['reuse'],upstream_status=row['upstream_status'],
                        runtime=bytes.fromhex(row['runtime_before_hex']))
            after={name:row[name] for name in SCALARS}
            after['runtime_guarded']=bytes.fromhex(row['runtime_after_guarded_hex'])
            assert row['index']==index and row['name']==case['name']
            assert before=={name:case[name] for name in ('reuse','upstream_status','runtime')}
            assert all(row[name]==case[name] for name in ('counter','dirty_seed','sequence_index'))
            validate_observation(before,after,previous);previous=after
            entered=int(before['upstream_status']==0)
            counts['transport_attempts']+=1;counts['native_entries']+=entered
            counts['import_admissions']+=after['import_admitted'];counts['upstream_refusals']+=after['fatal_calls']
            counts['repeated_root_attempts']+=row['reuse'];counts['repeated_native_entries']+=row['reuse']*entered
            counts['upstream_high_word_refusals']+=int(before['upstream_status']>>32!=0)
            counts['upstream_high_only_refusals']+=int(before['upstream_status']!=0 and before['upstream_status']&0xffffffff==0)
    sequences=len(COUNTERS)*DIRTY_SEEDS
    assert counts['transport_attempts']==len(planned)==ATTEMPT_COUNT
    assert counts['native_entries']==counts['import_admissions']==sequences*UPSTREAM_STATUSES.count(0)
    assert counts['upstream_refusals']+counts['native_entries']==counts['transport_attempts']
    assert counts['repeated_root_attempts']==sequences*(len(UPSTREAM_STATUSES)-1)
    assert counts['repeated_native_entries']==counts['native_entries']
    assert counts['upstream_high_word_refusals']==sequences*sum(value>>32!=0 for value in UPSTREAM_STATUSES)
    assert counts['upstream_high_only_refusals']==sequences*sum(value!=0 and value&0xffffffff==0 for value in UPSTREAM_STATUSES)
    return counts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert platform.system()=='Linux' and platform.machine() in ('x86_64','amd64')
    args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-import-prepare-transport.v1',status='FAIL',
        output=str(output),runtime_qualified=False,guest_executions=0,privileged_operations=0,
        device_io_operations=0,host_physical_authority_claimed=False,physical_memory_access=False,
        full_linux_acceptance='HOLD',compiled_control_calls=0,synthetic_coordinator_calls=0,
        controlled_import_calls=0,deliberate_host_faults=0,commands=[])
    try:
        native_raw=args.native_report.read_bytes();native_id=identity(args.native_report)
        assert sha(native_raw)==native_id['sha256']
        built=native.verify(json.loads(native_raw))
        report['native_report']=native_id;report['native_object']=built['caller']
        (output/'native-report.json').write_bytes(native_raw)
        report['native_report_snapshot']=identity(output/'native-report.json')
        inputs={str(path.relative_to(ROOT)):identity(path) for path in source_paths()}
        for name,row in inputs.items():
            path=output/'inputs'/name;path.parent.mkdir(parents=True,exist_ok=True)
            raw=(ROOT/name).read_bytes();assert sha(raw)==row['sha256'];path.write_bytes(raw)
        report['source_inputs']=inputs
        fragment=production_fragment((output/'inputs'/ASM.relative_to(ROOT)).read_bytes())
        (output/'production-fragment.S').write_text(fragment)
        wrapper_path=output/'transport.S';wrapper_path.write_text(assembly_fixture(fragment))
        report['production_fragment']=identity(output/'production-fragment.S')
        report['host_wrapper_assembly']=identity(wrapper_path)
        tools={}
        for name in ('cc','as','ld'):
            found=shutil.which(name);assert found is not None,name
            tools[name]=identity(Path(found).resolve())
        tools['python']=identity(Path(sys.executable).resolve());report['tools']=tools
        command_dir=output/'commands';command_dir.mkdir()
        def command(argv,*,stdin_path=None,stdout_path=None,pass_fds=()):
            index=len(report['commands'])
            out=Path(stdout_path) if stdout_path else command_dir/f'{index:02d}.stdout'
            err=command_dir/f'{index:02d}.stderr';started=time.monotonic_ns()
            row=dict(argv=list(map(str,argv)),returncode=None)
            try:
                with (open(stdin_path,'rb') if stdin_path else open(os.devnull,'rb')) as stdin:
                    with out.open('wb') as stdout,err.open('wb') as stderr:
                        proc=subprocess.run(row['argv'],stdin=stdin,stdout=stdout,stderr=stderr,
                            pass_fds=tuple(pass_fds),timeout=120,check=False)
                row['returncode']=proc.returncode
            except BaseException as error:
                row['error']=repr(error)
                raise
            finally:
                row['elapsed_ns']=time.monotonic_ns()-started
                if out.is_file():row['stdout']=identity(out)
                if err.is_file():row['stderr']=identity(err)
                if stdin_path:row['stdin']=identity(stdin_path)
                report['commands'].append(row)
            assert proc.returncode==0,(row['argv'],proc.returncode,str(err))
            return row
        c_object=output/'transport-c.o';s_object=output/'transport-assembly.o'
        tool_prefix=str(Path(tools['ld']['path']).parent)+'/'
        command([tools['cc']['path'],'-B'+tool_prefix,'-O2','-std=c11','-Wall','-Wextra','-Werror',
            '-fPIE','-fno-common','-c',output/'inputs'/HARNESS.relative_to(ROOT),'-o',c_object])
        command([tools['as']['path'],'--64','-o',s_object,wrapper_path])
        paths=[c_object,s_object,Path(built['caller']['path'])]
        object_ids=[identity(path) for path in paths];hashes=[row['sha256'] for row in object_ids]
        executable=output/'import-prepare-transport'
        with custody.sealed_objects(paths,hashes) as sealed:
            command([tools['cc']['path'],'-B'+tool_prefix,'-pie','-Wl,-Bsymbolic',
                '-Wl,-z,noexecstack','-Wl,-z,now','-Wl,--build-id=none',
                '-o',executable,*sealed['paths']],pass_fds=sealed['descriptors'])
            custody.verify_originals(paths,sealed['payloads'])
            report['immutable_link_inputs']=dict(object_identities=object_ids,
                sha256=sealed['sha256'],seals=sealed['seals'])
        report['native_text_binding']=native.text_bindings({native.EXPORT:built['caller']},executable)
        binding=bind_transport(executable);report['production_transport_binding']=binding
        object_image=elf(Path(built['caller']['path']).read_bytes())
        native_text=object_image['sections']['.text']['data']
        export_offset=object_image['symbols'][native.EXPORT]['value']
        final=elf(executable.read_bytes());text_row=report['native_text_binding'][native.EXPORT]
        assert bytes_at(final,text_row['text_base'],len(native_text))==native_text
        expected_transport=bytes.fromhex(binding['transport_bytes_hex'])
        seed=secrets.token_bytes(32);(output/'seed.bin').write_bytes(seed)
        report['seed']=identity(output/'seed.bin');cases=planned_cases(seed)
        inventory=[dict(name=row['name'],counter=row['counter'],dirty_seed=row['dirty_seed'],
            sequence_index=row['sequence_index'],reuse=row['reuse'],upstream_status=row['upstream_status'],
            runtime_sha256=sha(row['runtime'])) for row in cases]
        native.write_json(output/'case-inventory.json',inventory)
        report['case_inventory']=identity(output/'case-inventory.json')
        input_path=output/'input.bin'
        input_path.write_bytes(make_input(cases,native_text,export_offset,expected_transport))
        report['input']=identity(input_path)
        parsed_input=parse_input(input_path.read_bytes(),native_text,export_offset,expected_transport)
        assert parsed_input==[{key:row[key] for key in ('reuse','upstream_status','runtime')} for row in cases]
        output_path=output/'observations.bin'
        command([executable],stdin_path=input_path,stdout_path=output_path)
        observed=parse_output(output_path.read_bytes());report['observations']=identity(output_path)
        summaries=[];previous=None
        with gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',mtime=0) as trace:
            for index,(case,after) in enumerate(zip(cases,observed,strict=True)):
                before=parsed_input[index]
                row={name:after[name] for name in SCALARS}
                row.update(index=index,name=case['name'],counter=case['counter'],dirty_seed=case['dirty_seed'],
                    sequence_index=case['sequence_index'],runtime_before_hex=before['runtime'].hex(),
                    runtime_after_guarded_hex=after['runtime_guarded'].hex())
                # The binary observations already retain every result. Retain this
                # decoded row before its independent semantic comparison as well.
                trace.write((json.dumps(row,sort_keys=True)+'\n').encode());trace.flush()
                validate_observation(before,after,previous);previous=after
                summaries.append(dict(index=index,name=case['name'],reuse=after['reuse'],result=after['result'],
                    upstream_status=after['upstream_status'],import_admitted=after['import_admitted'],
                    fatal_calls=after['fatal_calls'],fatal_status=after['fatal_status'],
                    entry_rsp=after['entry_rsp'],call_rsp=after['call_rsp'],
                    return_rsp=after['return_rsp'],exit_rsp=after['exit_rsp'],
                    runtime_sha256=sha(after['runtime_guarded'][32:-32])))
        replay=replay_trace(output/'calls.jsonl.gz',cases)
        assert len(observed)==len(cases)==replay['transport_attempts']
        assert parse_output(output_path.read_bytes())==observed
        assert parse_input(input_path.read_bytes(),native_text,export_offset,expected_transport)==parsed_input
        native.verify(built)
        assert args.native_report.read_bytes()==native_raw and identity(args.native_report)==native_id
        assert (output/'native-report.json').read_bytes()==native_raw
        assert identity(output/'native-report.json')==report['native_report_snapshot']
        assert native.text_bindings({native.EXPORT:built['caller']},executable)==report['native_text_binding']
        assert bind_transport(executable)==binding
        assert [identity(path) for path in paths]==object_ids
        assert set(inputs)=={str(path.relative_to(ROOT)) for path in source_paths()}
        for name,row in inputs.items():
            assert identity(ROOT/name)==row
            assert sha((output/'inputs'/name).read_bytes())==row['sha256']
        for row in tools.values():assert identity(row['path'])==row
        for row in report['commands']:
            assert identity(row['stdout']['path'])==row['stdout']
            assert identity(row['stderr']['path'])==row['stderr']
            if 'stdin' in row:assert identity(row['stdin']['path'])==row['stdin']
        for name in ('production_fragment','host_wrapper_assembly','seed','case_inventory','input','observations'):
            assert identity(report[name]['path'])==report[name]
        artifacts={str(path.relative_to(output)):identity(path)
                   for path in sorted(output.rglob('*')) if path.is_file()}
        native.write_json(output/'artifacts.json',artifacts)
        assert all(identity(output/name)==row for name,row in artifacts.items())
        report.update(replay)
        report.update(status='PASS',cases=summaries,
            actual_coordinator_calls=replay['native_entries'],total_native_coordinator_calls=replay['native_entries'],
            successful_calls=replay['import_admissions'],counter_boundary_values=len(COUNTERS),
            dirty_seeds_per_counter=DIRTY_SEEDS,upstream_status_sequence=list(UPSTREAM_STATUSES),
            root_sequences=len(COUNTERS)*DIRTY_SEEDS,roots_reused_without_reset=True,
            previous_actual_roots_matched_next_input=True,complete_root_bytes_per_attempt=512,
            runtime_guard_bytes_per_attempt=64,complete_root_bytes_compared=512*replay['transport_attempts'],
            runtime_guard_bytes_compared=64*replay['transport_attempts'],preserved_runtime_bytes_per_native_entry=496,
            complete_runtime_root_compared=True,runtime_guards_unchanged=True,
            upstream_refusals_preserve_complete_root=True,upstream_refusals_skip_native_owner=True,
            call_rsp_alignment=16,actual_rsp_restored=True,call_rsp_is_host_prelude_capture=True,
            loaded_native_text_unchanged=True,original_loaded_native_text_checked_before_and_after_every_attempt=True,
            loaded_production_transport_checked_before_and_after_every_attempt=True,
            loaded_production_transport_bytes=35,loaded_owner_transport_bytes=26,
            production_fragment_copied_verbatim=True,original_snapshot_full_u64_guard_copied=True,
            ordinary_pie_process=True,ordinary_owned_data_root=True,fixed_address_mapping_used=False,
            import_admission_is_host_successor_marker=True,production_snapshot_calls=0,production_import_calls=0,
            upstream_statuses_are_saved_scalars=True,synthetic_snapshot_provider_calls=0,
            native_entry_count_basis='bound sole native CALL on each zero-upstream path reaching the import marker',
            nonzero_snapshot_status_execution_tested=True,nonzero_native_owner_status_execution_tested=False,
            intermediate_publication_order_observed=False,independent_trace_readback=replay,
            trace=identity(output/'calls.jsonl.gz'),artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            full_runtime_physical_binding_and_boot_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','transport_attempts','native_entries',
        'import_admissions','upstream_refusals','native_refusals','repeated_root_attempts',
        'loaded_production_transport_bytes','guest_executions')}))

if __name__=='__main__':
    main()
