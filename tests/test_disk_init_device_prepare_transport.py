#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run the exact device-preparation transport in an isolated ordinary PIE process."""
from __future__ import annotations
import argparse,gzip,hashlib,json,os,platform,secrets,shutil,struct,subprocess,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Device-preparation transport checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_device_prepare_build_support as native
from hia_object_snapshot import sealed_objects,verify_originals
ASM=ROOT/'arch/x86_64/disk_init_boot.S'
HARNESS=ROOT/'tests/fixtures/disk_init_device_prepare_transport.c'
MASK=(1<<64)-1
RESERVATION_BASE=0x5ef000
RESERVATION_BYTES=8192
DEVICE_BASE=0x5f0000
GUARD=b'\x6b'*32
COUNTERS=(0,1,2,255,256,65535,65536,0x7fffffff,0xffffffff,1<<32,
          (1<<32)+1,(1<<63)-1,1<<63,MASK-2,MASK-1,MASK)
SCALARS=('result','entry_rsp','call_rsp','return_rsp','exit_rsp','snapshot_admitted',
         'fatal_calls','fatal_status','runtime_address','device_address','reuse')
sha,identity,elf=native.sha,native.identity,native.elf

def word(raw,offset):
    return struct.unpack_from('<Q',raw,offset)[0]

def put(raw,offset,value):
    struct.pack_into('<Q',raw,offset,value&MASK)

def prediction(runtime,reservation):
    """Independent complete-root ABI oracle; no generated-code evaluation."""
    assert len(runtime)==512 and len(reservation)==8192
    expected_runtime=bytearray(runtime)
    expected_reservation=bytearray(reservation)
    expected_reservation[4096:4352]=bytes(256)
    put(expected_runtime,144,1)
    put(expected_runtime,16,3)
    put(expected_runtime,48,word(runtime,48)+1)
    return bytes(expected_runtime),bytes(expected_reservation)

def planned_cases(seed):
    assert len(COUNTERS)==len(set(COUNTERS))==16 and len(seed)==32
    rows=[]
    for counter in COUNTERS:
        for dirty_seed in range(8):
            name=f'counter-{counter}-seed-{dirty_seed}'
            runtime=bytearray(hashlib.shake_256(seed+name.encode()+b'runtime').digest(512))
            put(runtime,48,counter)
            put(runtime,16,0xfedcba9876543200|dirty_seed)
            put(runtime,144,MASK^dirty_seed)
            dirty=hashlib.shake_256(seed+name.encode()+b'reservation').digest(8192)
            reservation=bytes(value or 0xa5 for value in dirty)
            for repeat in range(2):
                rows.append(dict(name=f'{name}-call-{repeat}',counter=counter,
                    dirty_seed=dirty_seed,reuse=repeat,runtime=bytes(runtime),reservation=reservation))
                runtime,reservation=prediction(runtime,reservation)
    assert len(rows)==256 and sum(row['reuse'] for row in rows)==128
    return rows

def production_fragment(raw):
    source=raw.decode('utf-8')
    first='device_prepare_arguments_site:\n';last='snapshot_arguments_site:\n'
    assert source.count(first)==source.count(last)==1
    start=source.index(first);end=source.index(last,start)
    fragment=source[start:end]
    assert fragment.count('call native_disk_init_device_prepare')==1
    assert 'device_prepare_call_return:\n    testq %rax,%rax\n    jne fatal_status\n' in fragment
    assert fragment.endswith('device_prepare_guard_return:\ndevice_context_initialize_return:\n')
    return fragment

def assembly_fixture(fragment):
    # Global directives and ordinary host prologue/epilogues are outside the copied span.
    globals_=('device_prepare_transport_invoke','device_prepare_arguments_site',
        'device_prepare_call_site','device_prepare_call_return','device_prepare_guard_return',
        'device_context_initialize_return','snapshot_arguments_site','fatal_status',
        'transport_runtime_backing','runtime_state','exec_fetch_context',
        'transport_entry_rsp','transport_call_rsp','transport_return_rsp','transport_exit_rsp',
        'transport_admitted','transport_fatal','transport_fatal_status')
    declarations=''.join('.global '+name+'\n' for name in globals_)
    prefix='''/* Host-only ordinary wrapper; the production fragment below is verbatim. */
.set CTX,0x5f0000
.section .text,"ax",@progbits
.balign 16
'''+declarations+'''.type device_prepare_transport_invoke,@function
device_prepare_transport_invoke:
    movq %rsp,transport_entry_rsp(%rip)
    pushq %rbp
    movq %rsp,transport_call_rsp(%rip)
'''
    suffix='''snapshot_arguments_site:
    /* Record the successor; return before snapshot arguments or device I/O. */
    incq transport_admitted(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
    /* Retain the original production near-branch encoding. */
    .fill 256,1,0x90
fatal_status:
    movq %rax,transport_fatal_status(%rip)
    incq transport_fatal(%rip)
    movq %rsp,transport_return_rsp(%rip)
    popq %rbp
    movq %rsp,transport_exit_rsp(%rip)
    ret
.size device_prepare_transport_invoke,.-device_prepare_transport_invoke
.section .data,"aw",@progbits
.balign 16
transport_runtime_backing:
    .fill 32,1,0x6b
runtime_state:
exec_fetch_context:
    .fill 512,1,0
    .fill 32,1,0x6b
.section .bss,"aw",@nobits
.balign 8
'''
    for name in ('transport_entry_rsp','transport_call_rsp','transport_return_rsp','transport_exit_rsp',
                 'transport_admitted','transport_fatal','transport_fatal_status'):
        suffix+=name+': .skip 8\n'
    suffix+='.section .note.GNU-stack,"",@progbits\n'
    fixture=prefix+fragment+suffix
    assert fixture[len(prefix):len(prefix)+len(fragment)]==fragment and fixture.count(fragment)==1
    return fixture

def bytes_at(parsed,address,size):
    return native.prior.fetch.disk.block.section_bytes_at(parsed,address,size)

def bind_transport(path):
    raw=Path(path).read_bytes()
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<H',raw,16)[0]==3
    final=elf(raw)
    symbols={name:row['value'] for name,row in final['symbols'].items()}
    site=symbols['device_prepare_arguments_site'];called=symbols['device_prepare_call_site']
    returned=symbols['device_prepare_call_return'];successor=symbols['snapshot_arguments_site']
    runtime=symbols['exec_fetch_context']
    assert runtime==symbols['runtime_state']==symbols['transport_runtime_backing']+32
    assert runtime%16==0
    arguments=(b'\x48\x8d\x3d'+struct.pack('<i',runtime-(site+7))+
        b'\xbe'+struct.pack('<I',512)+b'\xba'+struct.pack('<I',0x5f0000)+
        b'\xb9'+struct.pack('<I',256))
    assert len(arguments)==22 and called==site+22 and returned==called+5
    call=b'\xe8'+struct.pack('<i',symbols[native.EXPORT]-returned)
    guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',symbols['fatal_status']-(returned+9))
    assert len(guard)==9 and returned+9==successor
    assert successor==symbols['device_prepare_guard_return']==symbols['device_context_initialize_return']
    expected=arguments+call+guard
    assert len(expected)==36 and bytes_at(final,site,36)==expected
    def store_rsp(at,name):
        return b'\x48\x89\x25'+struct.pack('<i',symbols[name]-(at+7))
    entry=symbols['device_prepare_transport_invoke']
    prefix=store_rsp(entry,'transport_entry_rsp')+b'\x55'+store_rsp(entry+8,'transport_call_rsp')
    assert site==entry+len(prefix) and len(prefix)==15
    assert bytes_at(final,entry,len(prefix))==prefix
    normal=b'\x48\xff\x05'+struct.pack('<i',symbols['transport_admitted']-(successor+7))
    normal+=store_rsp(successor+7,'transport_return_rsp')+b'\x5d'
    normal+=store_rsp(successor+15,'transport_exit_rsp')+b'\xc3'
    assert len(normal)==23 and bytes_at(final,successor,len(normal))==normal
    assert symbols['fatal_status']>=successor+len(normal)+256
    return dict(executable=identity(path),pie=True,site=site,call_site=called,
        call_return=returned,successor=successor,native_export=native.EXPORT,
        native_address=symbols[native.EXPORT],runtime_address=runtime,device_address=DEVICE_BASE,
        root_bytes=[512,256],machine_argument_words=4,
        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),status_guard_bytes_hex=guard.hex(),
        transport_bytes_hex=expected.hex(),transport_bytes=36,status_bits=64,
        host_prefix_bytes_hex=prefix.hex(),host_success_bytes_hex=normal.hex(),
        host_outer_stack_adjustment_bytes=8,production_snapshot_invoked=False,
        snapshot_successor_returns_before_argument_setup=True)

def source_paths():
    return sorted(set(native.source_paths())|{Path(__file__).resolve(),HARNESS,ASM})

def make_input(cases,native_text,export_offset,transport):
    raw=bytearray(b'H96TIN02'+struct.pack('<4Q',len(cases),len(native_text),export_offset,len(transport)))
    raw+=native_text;raw+=transport
    for row in cases:raw+=struct.pack('<Q',row['reuse'])+row['runtime']+row['reservation']
    return bytes(raw)

def parse_input(raw,native_text,export_offset,transport):
    assert raw[:8]==b'H96TIN02'
    count,text_bytes,offset,transport_bytes=struct.unpack_from('<4Q',raw,8)
    assert (count,text_bytes,offset,transport_bytes)==(256,len(native_text),export_offset,36)
    cursor=40
    assert raw[cursor:cursor+text_bytes]==native_text
    cursor+=text_bytes
    assert raw[cursor:cursor+transport_bytes]==transport
    cursor+=transport_bytes
    rows=[]
    for index in range(count):
        reuse=struct.unpack_from('<Q',raw,cursor)[0];cursor+=8
        runtime=raw[cursor:cursor+512];cursor+=512
        reservation=raw[cursor:cursor+8192];cursor+=8192
        assert reuse==index%2
        rows.append(dict(reuse=reuse,runtime=runtime,reservation=reservation))
    assert cursor==len(raw)
    return rows

def parse_output(raw):
    assert raw[:8]==b'H96TOU02' and struct.unpack_from('<Q',raw,8)[0]==256
    cursor=16;rows=[]
    for _ in range(256):
        values=struct.unpack_from('<11Q',raw,cursor);cursor+=88
        runtime=raw[cursor:cursor+576];cursor+=576
        reservation=raw[cursor:cursor+8192];cursor+=8192
        assert len(runtime)==576 and len(reservation)==8192
        rows.append(dict(zip(SCALARS,values),runtime_guarded=runtime,reservation=reservation))
    assert cursor==len(raw)
    return rows

def validate_observation(before,after,previous):
    expected_runtime,expected_reservation=prediction(before['runtime'],before['reservation'])
    assert after['result']==0 and after['snapshot_admitted']==1
    assert after['fatal_calls']==after['fatal_status']==0
    assert after['runtime_guarded']==GUARD+expected_runtime+GUARD
    assert after['reservation']==expected_reservation
    assert after['entry_rsp']==after['exit_rsp']
    assert after['call_rsp']==after['return_rsp']==after['entry_rsp']-8
    assert after['entry_rsp']%16==8 and after['call_rsp']%16==0
    assert after['runtime_address']%16==0 and after['device_address']==DEVICE_BASE
    first=after['runtime_address']-32;last=after['runtime_address']+544
    assert last<=RESERVATION_BASE or RESERVATION_BASE+RESERVATION_BYTES<=first
    assert after['reuse']==before['reuse']
    if before['reuse']:
        assert previous is not None
        assert previous['runtime_guarded']==GUARD+before['runtime']+GUARD
        assert previous['reservation']==before['reservation']
        assert previous['runtime_address']==after['runtime_address']
        assert previous['device_address']==after['device_address']
    for at,size in ((0,16),(24,24),(56,88),(152,360)):
        assert expected_runtime[at:at+size]==before['runtime'][at:at+size]
    assert expected_reservation[:4096]==before['reservation'][:4096]
    assert expected_reservation[4352:]==before['reservation'][4352:]

def replay_trace(path):
    counts=dict(native_entries=0,snapshot_admissions=0,refusal_calls=0,repeated_root_calls=0)
    previous=None
    with gzip.open(path,'rt',encoding='utf-8') as stream:
        for index,line in enumerate(stream):
            row=json.loads(line)
            before=dict(reuse=row['reuse'],runtime=bytes.fromhex(row['runtime_before_hex']),
                        reservation=bytes.fromhex(row['reservation_before_hex']))
            after={name:row[name] for name in SCALARS}
            after.update(runtime_guarded=bytes.fromhex(row['runtime_after_guarded_hex']),
                         reservation=bytes.fromhex(row['reservation_after_hex']))
            assert row['index']==index and row['reuse']==index%2
            validate_observation(before,after,previous)
            previous=after
            counts['native_entries']+=1
            counts['snapshot_admissions']+=after['snapshot_admitted']
            counts['refusal_calls']+=after['fatal_calls']
            counts['repeated_root_calls']+=row['reuse']
    assert counts==dict(native_entries=256,snapshot_admissions=256,refusal_calls=0,repeated_root_calls=128)
    return counts

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--native-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    assert platform.system()=='Linux' and platform.machine() in ('x86_64','amd64')
    args.native_report=args.native_report.resolve()
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-device-prepare-transport.v1',status='FAIL',
        output=str(output),runtime_qualified=False,guest_executions=0,privileged_operations=0,
        device_io_operations=0,host_physical_authority_claimed=False,full_linux_acceptance='HOLD',
        compiled_control_calls=0,synthetic_coordinator_calls=0,controlled_import_calls=0,commands=[])
    try:
        native_raw=args.native_report.read_bytes();native_id=identity(args.native_report)
        assert sha(native_raw)==native_id['sha256']
        built=native.verify(json.loads(native_raw))
        report['native_report']=native_id
        report['native_object']=built['caller']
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
            with (open(stdin_path,'rb') if stdin_path else open(os.devnull,'rb')) as stdin:
                with out.open('wb') as stdout,err.open('wb') as stderr:
                    proc=subprocess.run(list(map(str,argv)),stdin=stdin,stdout=stdout,stderr=stderr,
                        pass_fds=tuple(pass_fds),timeout=120,check=False)
            row=dict(argv=list(map(str,argv)),returncode=proc.returncode,
                elapsed_ns=time.monotonic_ns()-started,stdout=identity(out),stderr=identity(err))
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
        executable=output/'device-prepare-transport'
        with sealed_objects(paths,hashes) as sealed:
            command([tools['cc']['path'],'-B'+tool_prefix,'-pie','-Wl,-Bsymbolic',
                '-Wl,-z,noexecstack','-Wl,-z,now','-Wl,--build-id=none',
                '-o',executable,*sealed['paths']],pass_fds=sealed['descriptors'])
            verify_originals(paths,sealed['payloads'])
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
        inventory=[dict(name=row['name'],counter=row['counter'],dirty_seed=row['dirty_seed'],reuse=row['reuse'],
            runtime_sha256=sha(row['runtime']),reservation_sha256=sha(row['reservation'])) for row in cases]
        native.write_json(output/'case-inventory.json',inventory)
        report['case_inventory']=identity(output/'case-inventory.json')
        input_path=output/'input.bin'
        input_path.write_bytes(make_input(cases,native_text,export_offset,expected_transport))
        report['input']=identity(input_path)
        parsed_input=parse_input(input_path.read_bytes(),native_text,export_offset,expected_transport)
        assert parsed_input==[{key:row[key] for key in ('reuse','runtime','reservation')} for row in cases]
        output_path=output/'observations.bin'
        command([executable],stdin_path=input_path,stdout_path=output_path)
        observed=parse_output(output_path.read_bytes());report['observations']=identity(output_path)
        summaries=[];previous=None
        with gzip.GzipFile(filename=str(output/'calls.jsonl.gz'),mode='wb',mtime=0) as trace:
            for index,(case,after) in enumerate(zip(cases,observed,strict=True)):
                before=parsed_input[index];validate_observation(before,after,previous);previous=after
                row={name:after[name] for name in SCALARS}
                row.update(index=index,name=case['name'],counter=case['counter'],dirty_seed=case['dirty_seed'],
                    runtime_before_hex=before['runtime'].hex(),reservation_before_hex=before['reservation'].hex(),
                    runtime_after_guarded_hex=after['runtime_guarded'].hex(),
                    reservation_after_hex=after['reservation'].hex())
                trace.write((json.dumps(row,sort_keys=True)+'\n').encode())
                summaries.append(dict(index=index,name=case['name'],reuse=after['reuse'],result=after['result'],
                    snapshot_admitted=after['snapshot_admitted'],fatal_calls=after['fatal_calls'],
                    entry_rsp=after['entry_rsp'],call_rsp=after['call_rsp'],
                    return_rsp=after['return_rsp'],exit_rsp=after['exit_rsp'],
                    runtime_sha256=sha(after['runtime_guarded'][32:-32]),
                    reservation_sha256=sha(after['reservation'])))
        replay=replay_trace(output/'calls.jsonl.gz')
        assert len(observed)==len(cases)==replay['native_entries']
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
            actual_coordinator_calls=256,total_native_coordinator_calls=256,
            successful_calls=256,counter_boundary_values=16,dirty_seeds_per_counter=8,
            roots_reused_without_reset=True,previous_actual_roots_matched_next_input=True,
            complete_root_bytes_per_call=8704,runtime_guard_bytes_per_call=64,
            complete_root_bytes_compared=8704*256,runtime_guard_bytes_compared=64*256,
            preserved_runtime_bytes_per_call=488,preserved_reservation_bytes_per_call=7936,
            complete_runtime_root_compared=True,complete_reservation_compared=True,
            runtime_guards_unchanged=True,full_runtime_and_reservation_compared=True,
            call_rsp_alignment=16,actual_rsp_restored=True,loaded_native_text_unchanged=True,
            original_loaded_native_text_checked_before_and_after_every_call=True,
            loaded_production_transport_checked_before_and_after_every_call=True,
            loaded_production_transport_bytes=36,production_fragment_copied_verbatim=True,
            ordinary_pie_process=True,user_space_only_fixed_mapping=True,
            fresh_anonymous_userspace_reservation=True,
            fixed_mapping_mode='MAP_PRIVATE|MAP_ANONYMOUS|MAP_FIXED_NOREPLACE',
            mapping_does_not_replace_existing_regions=True,physical_memory_access=False,
            reservation=dict(base=RESERVATION_BASE,bytes=RESERVATION_BYTES),
            device_view=dict(base=DEVICE_BASE,bytes=256),
            snapshot_admission_is_host_successor_marker=True,production_snapshot_calls=0,
            nonzero_status_execution_tested=False,intermediate_publication_order_observed=False,
            independent_trace_readback=replay,trace=identity(output/'calls.jsonl.gz'),
            artifact_manifest=identity(output/'artifacts.json'),
            all_sources_tools_objects_loaded_text_and_saved_roots_reread=True,
            full_runtime_physical_binding_and_boot_stack_qualification_pending=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error))
        raise
    finally:
        native.write_json(output/'report.json',report)
    print(json.dumps({key:report[key] for key in ('status','native_entries','snapshot_admissions',
        'refusal_calls','repeated_root_calls','loaded_production_transport_bytes','guest_executions')}))

if __name__=='__main__':
    main()
