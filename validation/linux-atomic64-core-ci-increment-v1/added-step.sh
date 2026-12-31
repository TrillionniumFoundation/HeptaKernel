set -euo pipefail
root="$HIA_ATOMIC64_UNLESS_CI_ROOT"
cat > "$root/atomic64-core-report-readback.py" <<'PYCODE'
import hashlib,importlib.util,json,os,pathlib,stat,sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 core CI readback requires assertions')

REQUIRED = [".github/workflows/native-linux-atomic64-unless-v1.yml","src/linux_atomic64_core_v1.hepta","tools/author_linux_atomic64_core_v1.py","tools/build_linux_atomic64_core_v1.py","tools/linux_atomic64_core_v1.mk","tests/test_linux_atomic64_core_v1.py","tests/linux_atomic64_core_native_transport_v1.c","compatibility/linux-atomic64-core-v1-abi.json","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/atomic64_64.h","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/cmpxchg.h","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/cmpxchg_64.h","tests/linux_reference/atomic_bitops_v1_locked/arch/x86/include/asm/rmwcc.h","tests/linux_reference/atomic_bitops_v1_locked/include/linux/args.h","tests/linux_atomic64_core_v1/controls/fetch-add-returns-new.hepta","tests/linux_atomic64_core_v1/controls/try-cmpxchg-drops-expected.hepta"]
VARIANTS = ('correct','fetch-add-returns-new','try-cmpxchg-drops-expected')
CONTROL_BLOBS = {'fetch-add-returns-new':'8098620ebb2629cacc450438efca016d492d8de9',
    'try-cmpxchg-drops-expected':'145bf5326ef7e45bd9d98e6393826047421b7e46'}

def identity(path):
    path=pathlib.Path(path).resolve(strict=True);state=path.stat()
    assert stat.S_ISREG(state.st_mode) and state.st_nlink==1
    raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def checked(row):
    assert identity(row['path'])==row
    return pathlib.Path(row['path'])

def pair_checked(pair):
    assert set(pair)=={'original','retained'}
    for row in pair.values():checked(row)
    assert all(pair['original'][key]==pair['retained'][key] for key in ('bytes','sha256'))

def source_readback(root,checkout):
    context=json.loads((root/'context.json').read_bytes())
    assert context['schema']=='heptakernel.atomic64-unless-native-ci.v1' and context['status']=='SOURCE_FREEZE_PASS'
    assert context['source_commit']==context['expected_commit']==os.environ['GITHUB_SHA']
    rows={}
    for name in REQUIRED:
        expected=context['source_inputs'][name];path=checkout/name;actual=identity(path);raw=path.read_bytes()
        assert all(actual[key]==expected[key] for key in ('path','bytes','sha256'))
        assert stat.S_IMODE(path.stat().st_mode)==expected['mode']
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==expected['git_blob_sha1']
        retained=root/'sources'/name
        assert retained.read_bytes()==raw and stat.S_IMODE(retained.stat().st_mode)==expected['mode']
        rows[name]=expected
    return rows

def inline_checked(checkout,root,leaf):
    lines=(checkout/'.github/workflows/native-linux-atomic64-unless-v1.yml').read_text().splitlines(keepends=True)
    marker='cat > "$root/'+leaf+'"'
    starts=[i for i,line in enumerate(lines) if marker in line]
    assert len(starts)==1
    start=starts[0]+1;end=next(i for i in range(start,len(lines)) if lines[i].strip()=='PYCODE')
    assert all(line.startswith('        ') for line in lines[start:end])
    assert ''.join(line[8:] for line in lines[start:end]).encode()==(root/leaf).read_bytes()

def verify_variant(root,checkout,variant,reader):
    correct=variant=='correct';folder=root/'atomic64-core'/variant
    build_path=folder/'build/report.json';native_path=folder/'native/report.json';output=native_path.parent
    build=json.loads(build_path.read_bytes());native=json.loads(native_path.read_bytes());execution=native['execution']
    assert reader.admit(build_path,folder/'build/linux-atomic64-core.so')==build
    assert build['default_runtime_adopted'] is False and build['full_linux_acceptance']=='HOLD'
    assert build['hia_compiler_invocations']==2 and build['native_subject_calls']==build['guest_executions']==0
    source=checkout/('src/linux_atomic64_core_v1.hepta' if correct else
        'tests/linux_atomic64_core_v1/controls/'+variant+'.hepta')
    assert build['source']==identity(source)==native['subject_source']
    if correct:
        assert build['source']['sha256']=='b0d728425c01242dc3af302d23c0a41849524a6de08693c71a54dad413b475cf'
    else:
        raw=source.read_bytes()
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==CONTROL_BLOBS[variant]
    assert native['schema']=='heptakernel.linux-atomic64-core-native.v1'
    assert execution['schema']=='heptakernel.linux-atomic64-core-native-worker.v1'
    assert native['status']==execution['status']==('PASS' if correct else 'FAIL')
    assert native['behavioral_mismatch'] is execution['behavioral_mismatch'] is (not correct)
    assert native['native_call_count_known'] is execution['native_call_count_known'] is True
    assert native['final_custody_readback_completed'] is True
    assert native['hia_compiler_invocations']==native['guest_executions']==0 and native['reference_c_compiler_invocations']==1
    assert native['default_runtime_adopted'] is native['runtime_qualified'] is False
    assert native['hardware_or_guest_kernel_claimed'] is native['weak_memory_model_proof_claimed'] is False
    assert native['full_linux_acceptance']=='HOLD'
    assert native['linux_reference_revision']=='7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
    for key in ('native_subject_calls','native_reference_calls'):
        assert type(native[key]) is int and native[key]==execution[key]>0
    assert native['build_report']['original']==identity(build_path)
    assert native['library_input']['original']==build['library']==identity(folder/'build/linux-atomic64-core.so')
    assert native['subject_source_retained']['original']==build['source_input']['retained']
    assert native['subject_text_input']['original']==build['library_text']
    assert native['test_driver']['original']==identity(checkout/'tests/test_linux_atomic64_core_v1.py')
    assert native['transport_input']['original']==identity(checkout/'tests/linux_atomic64_core_native_transport_v1.c')
    assert native['abi_input']['original']==identity(checkout/'compatibility/linux-atomic64-core-v1-abi.json')
    for key in ('build_report','library_input','subject_source_retained','subject_text_input','test_driver','transport_input','abi_input'):
        pair_checked(native[key])
    for key in ('source_input','builder_input','original_validator','original_lock','qualification_report'):
        pair_checked(build[key])
    for pair in build['qualification_artifacts'].values():pair_checked(pair)
    for key in ('source','library','object','library_text','compiler_stdin','compiler'):checked(build[key])
    for row in build['tools'].values():checked(row)
    assert build['builder_input']['original']==identity(checkout/'tools/build_linux_atomic64_core_v1.py')
    assert native['build_profile_qualification']==build['compiler_qualification']

    assert set(native['linux_original_headers'])==set(reader.HEADERS)
    for name,(tree,digest) in reader.HEADERS.items():
        pair=native['linux_original_headers'][name];pair_checked(pair)
        assert pair['original']==identity(checkout/'tests/linux_reference'/tree/name)
        assert pair['original']['sha256']==digest
    assert set(native['host_transport_shims'])==set(reader.SHIMS)
    for name,body in reader.SHIMS.items():
        assert checked(native['host_transport_shims'][name])==output/'host-transport'/name
        assert checked(native['host_transport_shims'][name]).read_text()==body
    abi=json.loads(checked(native['abi_input']['retained']).read_bytes())
    assert abi['schema']=='heptakernel.linux-atomic64-core-abi.v1'
    assert abi['source_sha256']==identity(checkout/'src/linux_atomic64_core_v1.hepta')['sha256']
    assert [row['symbol'] for row in abi['exports']]==list(reader.PUBLIC)
    assert [len(row['arguments']) for row in abi['exports']]==[
        1 if op in reader.UNARY else 3 if op in (14,15) else 2 for op in range(23)]
    contract=native['reference_contract']
    for key in ('original_header_bytes_unchanged','full_original_headers_included','ordinary_owned_rw_memory_only',
                'eight_native_pthreads','void_returns_adapted_to_zero','private_expected_word_exclusive_per_caller',
                'finite_external_cas_retry_counts_retained_separately'):
        assert contract[key] is True
    assert contract['linux_functions_called']==[row['linux'] for row in abi['exports']]
    assert contract['configuration']=={'CONFIG_64BIT':1,'CONFIG_X86_64':1,'CONFIG_X86_32':'undefined'}
    assert contract['lock_prefix']=='lock; ' and contract['mixed_set_rmw_native_pthreads']==2
    assert contract['python_atomic_operation_reference'] is contract['internal_cas_retry_counts_claimed'] is False
    assert native['reference_library']==identity(output/'linux-atomic64-core-reference.so')
    assert native['reference_library_text']==identity(output/'reference.file.text')
    assert native['worker_result']==identity(output/'worker-result.json')
    assert json.loads(checked(native['worker_result']).read_bytes())==execution
    assert native['worker_configuration']==identity(output/'worker-config.json')
    config=json.loads(checked(native['worker_configuration']).read_bytes())
    assert config==dict(output=str(output),test_driver=native['test_driver']['retained'],
        subject_text=native['subject_text_input']['retained'],subject_library=native['library_input']['retained'],
        reference_library=native['reference_library'])
    for row in native['reference_tools'].values():checked(row)
    assert [row['label'] for row in native['commands']]==[
        'compile-original-linux-reference','reference-exports','reference-disassembly','native-worker']
    for index,command in enumerate(native['commands']):
        assert command['started'] is True and command['exit_code']==(0 if index<3 or correct else 1)
        assert command['timed_out'] is False and command['process_group_stopped'] is True
        assert command['stdout_captured'] is command['stderr_captured'] is True
        for key in ('stdout','stderr'):checked(command[key])
    cc=native['reference_tools']['cc']['path'];nm=native['reference_tools']['nm']['path']
    objdump=native['reference_tools']['objdump']['path'];reference=native['reference_library']['path']
    include=output/'inputs/linux-reference';shim=output/'host-transport'
    assert native['commands'][0]['argv']==[
        cc,'-std=gnu11','-O2','-fwrapv','-fno-strict-aliasing','-fPIC','-fno-ipa-icf','-shared',
        '-pthread','-Wl,-z,noexecstack','-Wl,-z,defs','-Wall','-Wextra','-Werror',
        '-I',str(shim),'-I',str(include/'arch/x86/include'),'-I',str(include/'include'),
        '-o',reference,native['transport_input']['retained']['path']]
    assert native['commands'][1]['argv']==[nm,'-D','--defined-only','--format=posix',reference]
    assert native['commands'][2]['argv']==[objdump,'-d','-M','intel',reference]
    argv=native['commands'][3]['argv']
    assert len(argv)==7 and pathlib.Path(argv[0]).resolve()==pathlib.Path(sys.executable).resolve()
    assert argv[1:]==['-I','-S','-B',native['test_driver']['retained']['path'],'--worker',native['worker_configuration']['path']]
    summary_keys=('status','native_subject_calls','native_reference_calls','native_call_count_known',
        'sequential_cases','concurrent_trials','mixed_set_rmw_trials','behavioral_mismatch')
    assert json.loads(checked(native['commands'][3]['stdout']).read_bytes())=={key:execution[key] for key in summary_keys}
    assert checked(native['commands'][3]['stderr']).read_bytes()==b''
    assert execution['complete_sealed_images_unchanged'] is True and len(execution['sealed_images'])==2
    receipts={row['label']:row for row in execution['sealed_images']}
    assert set(receipts)=={'subject','reference'} and len(execution['loaded_text_observations'])==4
    for row in execution['loaded_text_observations']:
        label=row['label'];receipt=receipts[label]
        assert receipt['seals']==15 and all(receipt[key]==config[label+'_library'][key] for key in ('bytes','sha256'))
        symbol='f0' if label=='subject' else 'oracle_f0'
        text,virtual,value=reader.elf_text(config[label+'_library']['path'],symbol)
        assert row['symbol']==symbol and row['text_virtual']==virtual and row['symbol_virtual']==value
        assert row['symbol_address']==row['load_bias']+value and row['load_bias']>0
        assert row['text_bytes']==len(text) and row['file_text_sha256']==hashlib.sha256(text).hexdigest()
        assert checked(row['loaded_text']).read_bytes()==text
        assert checked(config['subject_text'] if label=='subject' else native['reference_library_text']).read_bytes()==text
        first=row['load_bias']+virtual;end=first+len(text);spans=[]
        for line in row['mapped_file_segments']:
            fields=line.split(maxsplit=5)
            assert len(fields)==6 and int(fields[4])==receipt['inode']
            assert tuple(int(part,16) for part in fields[3].split(':'))==(receipt['device_major'],receipt['device_minor'])
            assert fields[1].startswith('r-x') and 'w' not in fields[1]
            left,right=(int(part,16) for part in fields[0].split('-'))
            assert right>first and left<end
            spans.append((max(first,left),min(end,right)))
        cursor=first
        for left,right in sorted(spans):
            assert left==cursor and right>left;cursor=right
        assert cursor==end
    assert native['independent_return_record_readback']==identity(output/'readback.json')
    persisted=reader.verify_execution(output,execution,config)
    assert persisted==native['independent_return_counts']==json.loads(checked(native['independent_return_record_readback']).read_bytes())
    assert persisted['schema']=='heptakernel.linux-atomic64-core-native-readback.v1'
    assert persisted['status']=='PASS' and persisted['functional_status']==('PASS' if correct else 'FAIL')
    assert persisted['new_native_calls']==0 and persisted['hidden_internal_retry_count_claimed'] is False
    assert persisted['external_retry_counts_are_returned_thread_counters'] is True
    for side in ('subject','reference'):assert persisted['native_'+side+'_calls']==native['native_'+side+'_calls']
    events=[json.loads(line) for line in checked(execution['case_stream']).read_text().splitlines()]
    if correct:
        assert execution['sequential_cases']==execution['sequential_return_comparisons']==8146
        assert execution['concurrent_trials']==len(execution['concurrent_observations'])==26
        assert execution['mixed_set_rmw_trials']==len(execution['mixed_set_rmw_observations'])==64
        assert execution['eight_native_pthreads'] is True and execution['mixed_set_rmw_native_pthreads']==2
        assert execution['python_callbacks_in_native_threads'] is execution['internal_hia_cas_retries_counted'] is False
        assert persisted['parallel_records']==52 and persisted['mixed_set_rmw_records']==128
        for side in ('subject','reference'):assert all(execution['per_export_'+side+'_returns'])
        for kind,key in (('parallel','concurrent_observations'),('mixed-set-rmw','mixed_set_rmw_observations')):
            observations=execution[key];rows=[event for event in events if event['kind']==kind]
            assert len(rows)==2*len(observations)
            for event in rows:
                observed=observations[event['trial']];side=event['observation']['implementation']
                assert event['observation']==observed[side]
                assert all(observed[k]==value for k,value in event.items() if k!='observation')
    else:
        expected_calls=1 if variant=='fetch-add-returns-new' else 2
        expected_export='f12' if expected_calls==1 else 'f15'
        failure=execution['first_failure']
        assert failure['export']==expected_export and failure['kind']=='control-sensitive' and failure['case']==expected_calls-1
        assert native['native_subject_calls']==native['native_reference_calls']==expected_calls
        assert len(events)==persisted['sequential_return_events']==execution['sequential_attempts']==expected_calls
        assert execution['sequential_cases']==execution['sequential_return_comparisons']==expected_calls-1
        assert execution['concurrent_trials']==execution['mixed_set_rmw_trials']==0
        assert execution['concurrent_observations']==execution['mixed_set_rmw_observations']==[]
        assert all(failure[key]==value for key,value in events[-1].items())
        if expected_calls==1:
            assert failure['reason']=='Native return differs from original Linux C'
            assert failure['actual']!=failure['expected_return']
        else:
            assert failure['reason']=='Native memory differs from original Linux C'
            assert failure['actual']==failure['expected_return']
            assert failure['subject_after_sha256']!=failure['reference_after_sha256']
        before=(output/'failure-before.bin').read_bytes()
        subject_after=(output/'failure-subject.bin').read_bytes()
        reference_after=(output/'failure-reference.bin').read_bytes()
        assert len(before)==len(subject_after)==len(reference_after)>=1024
        assert hashlib.sha256(subject_after).hexdigest()==failure['subject_after_sha256']
        assert hashlib.sha256(reference_after).hexdigest()==failure['reference_after_sha256']
        words=lambda raw:[int.from_bytes(raw[64+8*i:72+8*i],'little') for i in range(17)]
        assert words(before)==[int(value,16) for value in failure['input_words']]
        if expected_calls==1:
            assert subject_after==reference_after
            assert failure['expected_return']==failure['old']
            assert failure['actual']==(failure['old']+failure['operand'])&((1<<64)-1)
        else:
            assert failure['actual']==failure['expected_return']==0
            assert words(subject_after)[0]==failure['expected']
            assert words(reference_after)[0]==failure['old']
            assert words(subject_after)[8]==words(reference_after)[8]==failure['old']
    assert reader.admit(build_path,folder/'build/linux-atomic64-core.so')==build
    for key in ('build_report','library_input','subject_source_retained','subject_text_input','test_driver','transport_input','abi_input'):
        pair_checked(native[key])
    return dict(variant=variant,status='PASS' if correct else 'CONTROL_REJECTED_PASS',
        original_native_status=native['status'],build_report=identity(build_path),native_report=identity(native_path),
        worker_result=native['worker_result'],worker_configuration=native['worker_configuration'],
        case_stream=execution['case_stream'],saved_return_readback=native['independent_return_record_readback'],
        failure_memory_evidence=None if correct else {name:identity(output/name) for name in (
            'failure-before.bin','failure-subject.bin','failure-reference.bin')},
        subject_library=build['library'],reference_library=native['reference_library'],
        observed_subject_calls=native['native_subject_calls'],observed_reference_calls=native['native_reference_calls'],
        independent_return_counts=persisted,new_native_calls_during_readback=0)

def plans(root,checkout):
    python=str(pathlib.Path(sys.executable).resolve())
    base=['make','-f','tools/linux_atomic64_core_v1.mk','HIA_ATOMIC64_CORE_PYTHON='+python]
    result=[dict(label='source',argv=base+['check-linux-atomic64-core-v1-source'],exit_code=0)]
    for variant in VARIANTS:
        folder=root/'atomic64-core'/variant;build=folder/'build';native=folder/'native'
        if variant=='correct':
            argv=base+['build-linux-atomic64-core-v1',
                'HIA_ATOMIC64_CORE_COMPILER_DIR='+str(root/'toolchains/profiles/kernel'),
                'HIA_ATOMIC64_CORE_QUALIFICATION_ROOT='+str(checkout),
                'HIA_ATOMIC64_CORE_BUILD_OUTPUT='+str(build)]
        else:
            argv=[python,'-I','-S','-B','tools/build_linux_atomic64_core_v1.py',
                '--compiler-dir',str(root/'toolchains/profiles/kernel'),'--qualification-root',str(checkout),
                '--source',str(checkout/'tests/linux_atomic64_core_v1/controls'/(variant+'.hepta')),
                '--output',str(build)]
        result.append(dict(label=variant+'-build',argv=argv,exit_code=0))
        result.append(dict(label=variant+'-native',argv=base+['native-linux-atomic64-core-v1',
            'HIA_ATOMIC64_CORE_BUILD_REPORT='+str(build/'report.json'),
            'HIA_ATOMIC64_CORE_LIBRARY='+str(build/'linux-atomic64-core.so'),
            'HIA_ATOMIC64_CORE_NATIVE_OUTPUT='+str(native)],exit_code=0 if variant=='correct' else 2))
    correct=root/'atomic64-core/correct/build'
    messages={'source':'Linux atomic64 core author requires assertions\n',
        'build':'Atomic64 core qualification requires assertions\n',
        'native':'Atomic64 core native checks require assertions\n'}
    for flag in ('-O','-OO'):
        for entry in ('source','build','native'):
            label='guard-'+entry+'-'+flag[1:];output=root/'atomic64-core'/('forbidden-'+label)
            if entry=='source':
                arguments=['tools/author_linux_atomic64_core_v1.py','--check']
            elif entry=='build':
                arguments=['tools/build_linux_atomic64_core_v1.py','--compiler-dir',
                    str(root/'toolchains/profiles/kernel'),'--qualification-root',str(checkout),'--output',str(output)]
            else:
                arguments=['tests/test_linux_atomic64_core_v1.py','--build-report',str(correct/'report.json'),
                    '--library',str(correct/'linux-atomic64-core.so'),'--output',str(output)]
            result.append(dict(label=label,argv=[python,flag,'-I','-S','-B']+arguments,exit_code=1,
                guard_stderr=messages[entry],guard_output=str(output)))
    return result

def main():
    root=pathlib.Path(sys.argv[1]).resolve(strict=True);checkout=pathlib.Path.cwd().resolve()
    frozen=source_readback(root,checkout)
    for leaf in ('atomic64-core-run-campaign.py','atomic64-core-report-readback.py'):
        inline_checked(checkout,root,leaf)
    operation_path=root/'atomic64-core/operation.json'
    operation=json.loads(operation_path.read_bytes())
    assert operation['schema']=='heptakernel.atomic64-core-ci-commands.v1'
    assert operation['status']=='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK'
    assert operation['source_inputs']==frozen and operation['source_inputs_unchanged'] is True
    expected=plans(root,checkout)
    assert len(operation['commands'])==len(expected)==13
    guards=[]
    for plan,row in zip(expected,operation['commands']):
        assert row['label']==plan['label'] and row['argv']==plan['argv']
        assert row['cwd']==str(checkout) and row['started'] is True and row['exit_code']==plan['exit_code']
        assert row['timed_out'] is False and row['process_group_stopped'] is True
        assert json.loads(checked(row['argv_file']).read_bytes())==row['argv']
        assert checked(row['exitcode_file']).read_text()==str(row['exit_code'])+'\n'
        for stream in ('stdout','stderr'):checked(row[stream])
        if 'guard_output' in plan:
            assert row['guard_refused_before_output'] is True
            assert row['guard_new_compiler_invocations']==row['guard_new_native_calls']==0
            assert not pathlib.Path(plan['guard_output']).exists()
            assert checked(row['stdout']).read_bytes()==b''
            assert checked(row['stderr']).read_text()==plan['guard_stderr']
            guards.append(dict(label=plan['label'],status='REFUSED_BEFORE_OUTPUT',command=row))
    assert len(guards)==6
    driver=checkout/'tests/test_linux_atomic64_core_v1.py'
    spec=importlib.util.spec_from_file_location('atomic64_core_saved_ci_reader',driver)
    reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
    # Calls below only inspect retained files, ELF data and saved return records.
    variants=[verify_variant(root,checkout,variant,reader) for variant in VARIANTS]
    assert [row['status'] for row in variants]==['PASS','CONTROL_REJECTED_PASS','CONTROL_REJECTED_PASS']
    assert source_readback(root,checkout)==frozen
    report=dict(schema='heptakernel.atomic64-core-ci-campaign-readback.v1',status='PASS',
        campaign='independent-new-github-ci',operation_report=identity(operation_path),
        variants=variants,optimization_refusals=guards,source_inputs=frozen,
        readback_script=identity(__file__),native_source_reader=identity(driver),
        campaign_hia_compiler_invocations=6,campaign_reference_c_compiler_invocations=3,
        campaign_native_subject_calls=sum(row['observed_subject_calls'] for row in variants),
        campaign_native_reference_calls=sum(row['observed_reference_calls'] for row in variants),
        actual_return_count_known=True,original_negative_reports_preserved_as_fail=True,
        previous_local_full_evidence='UNAVAILABLE_NOT_USED',
        new_hia_compiler_invocations_during_readback=0,new_c_compiler_invocations_during_readback=0,
        new_native_subject_calls_during_readback=0,new_reference_calls_during_readback=0,
        new_guest_executions=0,default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    (root/'atomic64-core-readback-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',campaign_hia_compiler_invocations=6,campaign_reference_c_compiler_invocations=3,
        observed_subject_calls=report['campaign_native_subject_calls'],
        observed_reference_calls=report['campaign_native_reference_calls'],source_error_controls=2,
        optimization_refusals=6,new_native_calls_during_readback=0,new_guest_executions=0)))

if __name__=='__main__':
    main()
PYCODE
cat > "$root/atomic64-core-run-campaign.py" <<'PYCODE'
import importlib.util,json,os,pathlib,signal,subprocess,sys,time,traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic64 core CI campaign requires assertions')

root=pathlib.Path(sys.argv[1]).resolve(strict=True)
checkout=pathlib.Path.cwd().resolve()
spec=importlib.util.spec_from_file_location('atomic64_core_ci_decoder',root/'atomic64-core-report-readback.py')
decoder=importlib.util.module_from_spec(spec);spec.loader.exec_module(decoder)
for leaf in ('atomic64-core-run-campaign.py','atomic64-core-report-readback.py'):
    decoder.inline_checked(checkout,root,leaf)
frozen=decoder.source_readback(root,checkout)
output=root/'atomic64-core'
output.mkdir(mode=0o700,exist_ok=False)
commands=output/'commands';commands.mkdir(mode=0o700)
report=dict(schema='heptakernel.atomic64-core-ci-commands.v1',status='FAIL',commands=[],
    source_inputs=frozen,source_inputs_unchanged=False,campaign='independent-new-github-ci',
    previous_local_full_evidence='UNAVAILABLE_NOT_USED')
report_path=output/'operation.json'

def save():
    report_path.write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')

def run(plan):
    label=plan['label'];argv=plan['argv']
    row=dict(label=label,argv=argv,cwd=str(checkout),started=False,exit_code=None,
        timeout_seconds=600,timed_out=False,start_new_session=True,process_group_stopped=False)
    report['commands'].append(row)
    argv_path=commands/(label+'.argv.json');argv_path.write_text(json.dumps(argv)+'\n')
    row['argv_file']=decoder.identity(argv_path)
    save();process=None;started=time.monotonic_ns()
    if 'guard_output' in plan:
        assert not pathlib.Path(plan['guard_output']).exists()
    try:
        process=subprocess.Popen(argv,cwd=checkout,stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
        row['started']=True;save()
        try:
            stdout,stderr=process.communicate(timeout=600)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;os.killpg(process.pid,signal.SIGKILL)
            stdout,stderr=process.communicate()
        row['exit_code']=process.returncode
        for name,raw in (('stdout',stdout),('stderr',stderr)):
            path=commands/(label+'.'+name);path.write_bytes(raw);row[name]=decoder.identity(path)
        path=commands/(label+'.exitcode');path.write_text(str(process.returncode)+'\n')
        row['exitcode_file']=decoder.identity(path)
    except OSError as error:
        row['launch_error']=repr(error);raise
    finally:
        if process is not None:
            try:os.killpg(process.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            if process.poll() is None:process.wait(timeout=10)
            try:os.killpg(process.pid,0)
            except ProcessLookupError:row['process_group_stopped']=True
        row['duration_monotonic_ns']=time.monotonic_ns()-started
        save()
    assert row['process_group_stopped'] is True and row['timed_out'] is False
    assert row['exit_code']==plan['exit_code'],(label,row['exit_code'],plan['exit_code'])
    if 'guard_output' in plan:
        assert stdout==b'' and stderr.decode()==plan['guard_stderr']
        assert not pathlib.Path(plan['guard_output']).exists()
        row.update(guard_refused_before_output=True,guard_new_compiler_invocations=0,guard_new_native_calls=0)
        save()
    # A control Make exit of 2 is only a recorded command outcome here.
    # The separate decoder requires its exact executed functional counterexample.
    print(json.dumps(dict(label=label,exit_code=row['exit_code'],stdout=row['stdout'],stderr=row['stderr'])),flush=True)

save()
try:
    for plan in decoder.plans(root,checkout):run(plan)
    assert decoder.source_readback(root,checkout)==frozen
    report['source_inputs_unchanged']=True
    report['status']='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK'
except BaseException as error:
    report.update(error=repr(error),traceback=traceback.format_exc())
finally:
    save()
raise SystemExit(0 if report['status']=='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK' else 1)
PYCODE
for stage in campaign readback; do
  label="atomic64-core-$stage"
  case "$stage" in
    campaign) argv=(python3 -I -S -B "$root/atomic64-core-run-campaign.py" "$root") ;;
    readback) argv=(python3 -I -S -B "$root/atomic64-core-report-readback.py" "$root") ;;
  esac
  python3 -I -S -B -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${argv[@]}" > "$root/$label.argv.json"
  status=0
  "${argv[@]}" > "$root/$label.stdout" 2> "$root/$label.stderr" || status=$?
  printf '%s\n' "$status" > "$root/$label.exitcode"
  cat "$root/$label.stdout" "$root/$label.stderr"
  test "$status" -eq 0
done
