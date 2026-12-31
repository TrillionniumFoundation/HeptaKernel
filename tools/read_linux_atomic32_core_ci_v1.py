#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read a complete CAS32-provider and atomic32 CI campaign without executing code images."""
from __future__ import annotations
import hashlib
import importlib.util
import json
import os
import pathlib
from pathlib import Path
import stat
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit('Atomic32 core CI readback requires assertions')
sys.dont_write_bytecode = True

WORKFLOW = '.github/workflows/native-linux-atomic32-core-v1.yml'
CATALOG = 'validation/production-runtime-toolchains-v1-20261228/capsules.json'
UPSTREAM_MANIFEST = 'compatibility/hia-kernel-cas32-upstream-python-v1.json'
UPSTREAM_COMMIT = '565ee9bb13c06e6aaf748611747617379b76c4c2'
ARCHIVER_SHA256 = '15804a332281161c531e8d9f8fd9f286445b9456680f68c51e0766b35f4a0092'
REQUIRED = [".github/workflows/native-linux-atomic32-core-v1.yml",".github/workflows/hia-production-kernel-entry-v3.yml","tools/prepare_linux_atomic32_core_ci_v1.py","tools/run_linux_atomic32_core_ci_v1.py","tools/read_linux_atomic32_core_ci_v1.py","src/linux_atomic32_core_v1.hepta","tools/author_linux_atomic32_core_v1.py","tools/build_linux_atomic32_core_v1.py","tools/linux_atomic32_core_v1.mk","tests/test_linux_atomic32_core_v1.py","tests/linux_atomic32_core_native_transport_v1.c","compatibility/linux-atomic32-core-v1-abi.json","tests/linux_reference/atomic32_core_v1_locked/arch/x86/include/asm/atomic.h","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/atomic64_64.h","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/cmpxchg.h","tests/linux_reference/atomic64_core_v1_locked/arch/x86/include/asm/cmpxchg_64.h","tests/linux_reference/atomic_bitops_v1_locked/arch/x86/include/asm/rmwcc.h","tests/linux_reference/atomic_bitops_v1_locked/include/linux/args.h","tests/linux_atomic32_core_v1/controls/fetch-add-returns-new.hepta","tests/linux_atomic32_core_v1/controls/try-cmpxchg-drops-expected.hepta","tools/qualify_hia_kernel_cas32_v1.py","tools/author_hia_kernel_cas32_v1.py","tools/hia_kernel_cas32_overlay_v1.py","compatibility/hia-kernel-cas32-upstream-python-v1.json","tests/kernel_cas32_native_observer_v1.c","tests/read_kernel_cas32_native_v1.py","tools/restore_hia_selected_runtime_toolchains_v1.py","tools/restore_hia_production_runtime_toolchains_v1.py","tools/bootstrap_hia_kernel.py","compatibility/hia-kernel-toolchain-lock.json","validation/production-runtime-toolchains-v1-20261228/capsules.json","validation/qualified-kernel-vmviews-compilers-20261227/qualified-kernel-vmviews.tar.xz","validation/qualified-kernel-vmviews-compilers-20261227/manifest.json"]
VARIANTS = ('correct','fetch-add-returns-new','try-cmpxchg-drops-expected')
CONTROL_BLOBS = {'fetch-add-returns-new':'aaf6420831e94b9237030611a4fb53904868e4c7',
    'try-cmpxchg-drops-expected':'ff182289f61323db32a6f45999abb5493c9caf64'}

def require(condition, message):
    if not condition:
        raise ValueError(message)

def raw_file(path):
    path = Path(path).absolute()
    require(path == path.resolve(strict=True), 'Non-canonical file: '+str(path))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1, 'Regular unlinked file required: '+str(path))
    raw = path.read_bytes()
    after = path.lstat()
    fields = ('st_dev','st_ino','st_mode','st_size','st_mtime_ns','st_ctime_ns')
    require(all(getattr(before,k)==getattr(after,k) for k in fields) and len(raw)==before.st_size,
            'File changed during read: '+str(path))
    return raw

def identity(path):
    path=Path(path).resolve(strict=True);raw=raw_file(path)
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def checked(row):
    require(identity(row['path'])==row, 'Identity differs: '+str(row.get('path')))
    return Path(row['path'])

def git_blob(raw):
    return hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()

def pair_checked(pair):
    require(set(pair)=={'original','retained'}, 'Pair shape')
    for row in pair.values():checked(row)
    require(all(pair['original'][key]==pair['retained'][key] for key in ('bytes','sha256')), 'Pair bytes differ')

def load_module(name, path):
    module=types.ModuleType(name);module.__file__=str(Path(path).resolve(strict=True))
    exec(compile(raw_file(path),module.__file__,'exec',dont_inherit=True),module.__dict__)
    return module

def input_names(checkout):
    catalog=json.loads(raw_file(checkout/CATALOG))
    require(catalog['schema']=='heptakernel.production-runtime-toolchain-capsules.v1' and
            catalog['status']=='INTEGRITY_VERIFIED', 'Original seed catalog')
    names=set(REQUIRED)|set(catalog['validator_inputs'])
    capsule=catalog['capsules'][catalog['profiles']['kernel']['capsule']]
    names.update(capsule[key]['path'] for key in ('archive','manifest'))
    return sorted(names)

def source_readback(root,checkout):
    context=json.loads(raw_file(root/'context.json'))
    require(context['schema']=='heptakernel.atomic32-core-native-ci-source.v1' and
            context['status']=='SOURCE_FREEZE_PASS', 'Source freeze not complete')
    require(context['source_commit']==context['expected_commit']==os.environ['GITHUB_SHA'], 'Source commit')
    require(context['checkout']==str(checkout), 'Checkout identity')
    require(set(context['source_inputs'])==set(input_names(checkout)), 'Exact source closure')
    rows={}
    for name,expected in sorted(context['source_inputs'].items()):
        path=checkout/name;actual=identity(path);raw=raw_file(path)
        require(all(actual[key]==expected[key] for key in ('path','bytes','sha256')), 'Source bytes: '+name)
        require(stat.S_IMODE(path.stat().st_mode)==expected['mode'], 'Source mode: '+name)
        require(git_blob(raw)==expected['git_blob_sha1'], 'Source Git identity: '+name)
        retained=root/'sources'/name
        require(raw_file(retained)==raw and stat.S_IMODE(retained.stat().st_mode)==expected['mode'],
                'Retained source bytes or mode: '+name)
        rows[name]=expected
    catalog=json.loads(raw_file(checkout/CATALOG))
    for name,pin in catalog['validator_inputs'].items():
        require(all(rows[name][key]==pin[key] for key in ('bytes','sha256')), 'Seed dependency pin: '+name)
    manifest=json.loads(raw_file(checkout/UPSTREAM_MANIFEST))
    require(manifest['repository']=='TrillionniumFoundation/Hepta' and manifest['commit']==UPSTREAM_COMMIT,
            'Upstream manifest origin')
    require(context['upstream_commit']==UPSTREAM_COMMIT and len(manifest['files'])==559, 'Upstream commit/count')
    require(set(context['upstream_inputs'])=={entry['path'] for entry in manifest['files']}, 'Upstream source closure')
    require(set(context['upstream_modes'])==set(context['upstream_inputs']), 'Upstream modes inventory')
    for pin in manifest['files']:
        name=pin['path'];pair=context['upstream_inputs'][name]
        pair_checked(pair)
        require(pair['retained']['path']==str(root/'upstream'/name), 'Upstream retained path')
        for entry in pair.values():
            require(stat.S_IMODE(Path(entry['path']).stat().st_mode)==context['upstream_modes'][name], 'Upstream source mode')
        raw=raw_file(pair['retained']['path'])
        require(len(raw)==pin['bytes'] and git_blob(raw)==pin['git_blob_sha1'], 'Upstream source identity')
    archive=identity(root/'archive-evidence.py')
    require(archive['bytes']==2842 and archive['sha256']==ARCHIVER_SHA256 and
            archive==context['archiver'], 'Unchanged evidence archiver')
    require(context['compiler_calls_at_source_freeze']==context['native_subject_calls_at_source_freeze']==
            context['guest_executions_at_source_freeze']==0, 'Source freeze execution credit')
    require([row['label'] for row in context['commands']]==[
        'checkout-head','checkout-index','upstream-head','upstream-index'], 'Source Git commands')
    for row in context['commands']:
        require(row['started'] is True and row['exit_code']==0, 'Source Git result')
        require(json.loads(raw_file(row['argv_file']['path']))==row['argv'], 'Source Git argv')
        require(raw_file(row['exitcode_file']['path'])==b'0\n', 'Source Git terminal record')
        for key in ('argv_file','stdout','stderr','exitcode_file'):checked(row[key])
    require(raw_file(context['commands'][0]['stdout']['path']).decode().strip()==context['source_commit'],
            'Source head record')
    require(raw_file(context['commands'][2]['stdout']['path']).decode().strip()==UPSTREAM_COMMIT,
            'Upstream head record')
    return rows

def verify_variant(root,checkout,variant,reader):
    correct=variant=='correct';folder=root/'atomic32-core'/variant
    build_path=folder/'build/report.json';native_path=folder/'native/report.json';output=native_path.parent
    build=json.loads(build_path.read_bytes());native=json.loads(native_path.read_bytes());execution=native['execution']
    assert reader.admit(build_path,folder/'build/linux-atomic32-core.so',root/'provider')==build
    assert build['default_runtime_adopted'] is False and build['full_linux_acceptance']=='HOLD'
    assert build['hia_compiler_invocations']==2 and build['native_subject_calls']==build['guest_executions']==0
    source=checkout/('src/linux_atomic32_core_v1.hepta' if correct else
        'tests/linux_atomic32_core_v1/controls/'+variant+'.hepta')
    assert build['source']==identity(source)==native['subject_source']
    if correct:
        assert build['source']['sha256']=='05e70f02c0715532a7a299cccd82760b81a1a423c4b8c2d03f54d71e2eb07189'
    else:
        raw=source.read_bytes()
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==CONTROL_BLOBS[variant]
    assert native['schema']=='heptakernel.linux-atomic32-core-native.v1'
    assert execution['schema']=='heptakernel.linux-atomic32-core-native-worker.v1'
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
    assert native['library_input']['original']==build['library']==identity(folder/'build/linux-atomic32-core.so')
    assert native['subject_source_retained']['original']==build['source_input']['retained']
    assert native['subject_text_input']['original']==build['library_text']
    assert native['test_driver']['original']==identity(checkout/'tests/test_linux_atomic32_core_v1.py')
    assert native['transport_input']['original']==identity(checkout/'tests/linux_atomic32_core_native_transport_v1.c')
    assert native['abi_input']['original']==identity(checkout/'compatibility/linux-atomic32-core-v1-abi.json')
    for key in ('build_report','library_input','subject_source_retained','subject_text_input','test_driver','transport_input','abi_input'):
        pair_checked(native[key])
    for key in ('source_input','builder_input','original_validator','qualification_report','evidence_index'):
        pair_checked(build[key])
    for pair in build['provider_inputs'].values():pair_checked(pair)
    assert set(build['provider_inputs'])==set(build['provider_file_inventory'])
    assert build['compiler_directory']==str(root/'provider')
    assert build['compiler_admission']==build['compiler_qualification']
    assert build['profile']=='hepta.hia.program.kcas32.v1'
    assert build['locked_cmpxchg_operand_bits']==32 and build['cas_return_normalization_sites']==12
    assert build['retained_provider_admission_equal'] is True
    assert build['original_validator']['original']==identity(checkout/'tools/qualify_hia_kernel_cas32_v1.py')
    for name,pair in build['provider_inputs'].items():
        assert pair['original']==identity(root/'provider'/name)
        assert pair['retained']==identity(folder/'build/inputs/compiler-provider'/name)
    assert build['qualification_report']==build['provider_inputs']['qualification.json']
    assert build['evidence_index']==build['provider_inputs']['evidence-index.json']
    for key in ('provider_validator_input','provider_reader_input'):pair_checked(native[key])
    assert native['provider_validator_input']['original']==identity(checkout/'tools/qualify_hia_kernel_cas32_v1.py')
    assert native['provider_reader_input']['original']==identity(checkout/'tests/read_kernel_cas32_native_v1.py')
    assert native['compiler_directory']==str(root/'provider')
    assert native['compiler_profile_qualified'] is True
    assert native['provider_native_checks_are_preexisting_read_only_evidence'] is True
    assert native['provider_admission']==build['compiler_admission']
    assert set(native['provider_inputs'])==set(build['provider_inputs'])
    for name,pair in native['provider_inputs'].items():
        pair_checked(pair)
        assert pair['original']==build['provider_inputs'][name]['retained']
        assert pair['retained']==identity(output/'inputs/compiler-provider'/name)
    assert reader.provider_admission(output/'inputs/compiler-provider',
        native['provider_validator_input']['retained']['path'])==build['compiler_admission']
    for key in ('source','library','object','library_text','compiler_stdin','compiler'):checked(build[key])
    for row in build['tools'].values():checked(row)
    assert build['builder_input']['original']==identity(checkout/'tools/build_linux_atomic32_core_v1.py')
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
    assert abi['schema']=='heptakernel.linux-atomic32-core-abi.v1'
    assert abi['source_sha256']==identity(checkout/'src/linux_atomic32_core_v1.hepta')['sha256']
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
    assert native['reference_library']==identity(output/'linux-atomic32-core-reference.so')
    assert native['reference_library_text']==identity(output/'reference.file.text')
    assert native['worker_result']==identity(output/'worker-result.json')
    assert json.loads(checked(native['worker_result']).read_bytes())==execution
    assert native['worker_configuration']==identity(output/'worker-config.json')
    config=json.loads(checked(native['worker_configuration']).read_bytes())
    assert config==dict(output=str(output),test_driver=native['test_driver']['retained'],
        subject_text=native['subject_text_input']['retained'],subject_library=native['library_input']['retained'],
        reference_library=native['reference_library'],
        provider_directory=str(output/'inputs/compiler-provider'),provider_admission=native['provider_admission'],
        provider_validator=native['provider_validator_input']['retained'],
        provider_reader=native['provider_reader_input']['retained'])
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
    assert persisted['schema']=='heptakernel.linux-atomic32-core-native-readback.v1'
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
        offset=failure['word_data_offset']
        assert failure['counter_bytes']==failure['expected_bytes']==4
        assert offset==64+4*((expected_calls-1)&1)
        words=lambda raw:[int.from_bytes(raw[offset+4*i:offset+4*i+4],'little') for i in range(17)]
        input_words=[int(value,16) for value in failure['input_words']]
        assert len(input_words)==17 and all(0<=value<(1<<32) for value in input_words)
        assert words(before)==input_words
        expected_before=bytearray(b'\xa5'*len(before))
        for i,value in enumerate(input_words):
            expected_before[offset+4*i:offset+4*i+4]=value.to_bytes(4,'little')
        assert before==bytes(expected_before)
        if expected_calls==1:
            expected_after=bytearray(before)
            new_value=(failure['old']+failure['operand'])&((1<<32)-1)
            expected_after[offset+32:offset+36]=new_value.to_bytes(4,'little')
            assert subject_after==reference_after==bytes(expected_after)
            assert failure['expected_return']==failure['old']
            assert failure['actual']==new_value
        else:
            expected_reference=bytearray(before)
            expected_reference[offset:offset+4]=failure['old'].to_bytes(4,'little')
            assert subject_after==before
            assert reference_after==bytes(expected_reference)
            assert failure['actual']==failure['expected_return']==0
            assert words(subject_after)[0]==failure['expected']
            assert words(reference_after)[0]==failure['old']
            assert words(subject_after)[8]==words(reference_after)[8]==failure['old']
    assert reader.admit(build_path,folder/'build/linux-atomic32-core.so',root/'provider')==build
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
    python=str(Path(sys.executable).resolve())
    base=['make','-f','tools/linux_atomic32_core_v1.mk','HIA_ATOMIC32_CORE_PYTHON='+python]
    result=[
        dict(label='restore-seed',argv=[python,'-I','-S','-B',
            'tools/restore_hia_selected_runtime_toolchains_v1.py','--profile','kernel',
            '--output',str(root/'toolchains')],exit_code=0,timeout_seconds=600),
        dict(label='qualify-provider',argv=[python,'-I','-B','tools/qualify_hia_kernel_cas32_v1.py',
            '--upstream-root',str(root/'upstream'),'--compiler-dir',str(root/'toolchains/profiles/kernel'),
            '--qualification-root',str(checkout),'--output',str(root/'provider')],
            exit_code=0,timeout_seconds=8400),
        dict(label='source',argv=base+['check-linux-atomic32-core-v1-source'],exit_code=0,timeout_seconds=120)]
    for variant in VARIANTS:
        folder=root/'atomic32-core'/variant;build=folder/'build';native=folder/'native'
        if variant=='correct':
            argv=base+['build-linux-atomic32-core-v1',
                'HIA_ATOMIC32_CORE_COMPILER_DIR='+str(root/'provider'),
                'HIA_ATOMIC32_CORE_QUALIFICATION_ROOT='+str(checkout),
                'HIA_ATOMIC32_CORE_BUILD_OUTPUT='+str(build)]
        else:
            argv=[python,'-I','-S','-B','tools/build_linux_atomic32_core_v1.py',
                '--compiler-dir',str(root/'provider'),'--qualification-root',str(checkout),
                '--source',str(checkout/'tests/linux_atomic32_core_v1/controls'/(variant+'.hepta')),
                '--output',str(build)]
        result.append(dict(label=variant+'-build',argv=argv,exit_code=0,timeout_seconds=600))
        result.append(dict(label=variant+'-native',argv=base+['native-linux-atomic32-core-v1',
            'HIA_ATOMIC32_CORE_COMPILER_DIR='+str(root/'provider'),
            'HIA_ATOMIC32_CORE_BUILD_REPORT='+str(build/'report.json'),
            'HIA_ATOMIC32_CORE_LIBRARY='+str(build/'linux-atomic32-core.so'),
            'HIA_ATOMIC32_CORE_NATIVE_OUTPUT='+str(native)],
            exit_code=0 if variant=='correct' else 2,timeout_seconds=600))
    correct=root/'atomic32-core/correct/build'
    messages={'source':'Linux atomic32 core author requires assertions\n',
        'build':'Atomic32 core qualification requires assertions\n',
        'native':'Atomic32 core native checks require assertions\n'}
    for flag in ('-O','-OO'):
        for entry in ('source','build','native'):
            label='guard-'+entry+'-'+flag[1:];output=root/'atomic32-core'/('forbidden-'+label)
            if entry=='source':
                arguments=['tools/author_linux_atomic32_core_v1.py','--check']
            elif entry=='build':
                arguments=['tools/build_linux_atomic32_core_v1.py','--compiler-dir',
                    str(root/'provider'),'--qualification-root',str(checkout),'--output',str(output)]
            else:
                arguments=['tests/test_linux_atomic32_core_v1.py','--compiler-dir',str(root/'provider'),
                    '--build-report',str(correct/'report.json'),
                    '--library',str(correct/'linux-atomic32-core.so'),'--output',str(output)]
            result.append(dict(label=label,argv=[python,flag,'-I','-S','-B']+arguments,exit_code=1,
                timeout_seconds=30,guard_stderr=messages[entry],guard_output=str(output)))
    return result

def verify_seed(root,checkout):
    path=root/'toolchains/report.json';report=json.loads(raw_file(path))
    require(report['schema']=='heptakernel.selected-runtime-toolchain-restoration.v1' and
            report['status']=='SELECTED_COMPILERS_ADMITTED', 'Seed restoration failed')
    require(report['requested_profiles']==report['selected_profiles']==['kernel'], 'Only the original kernel seed')
    require(report['compiler_invocations']==report['subject_calls']==report['guest_executions']==0,
            'Restoration must not execute code images')
    require(report['original_validator_calls']==['bootstrap_hia_kernel.validate_compiler'] and
            report['prohibited_execution_events']==report['unexpected_file_reads']==[], 'Original full validator')
    require(report['complete_selected_readback'] is True and report['original_reports_unchanged'] is True and
            report['original_locks_unchanged'] is True, 'Seed restoration custody')
    original=load_module('_atomic32_ci_original_kernel_gate',checkout/'tools/bootstrap_hia_kernel.py')
    admission=original.validate_compiler(root/'toolchains/profiles/kernel')
    require(report['qualifications']=={'kernel':{'status':'PASS','result':admission}}, 'Original seed admission')
    for name,row in report['selected_inventory'].items():
        path=root/'toolchains'/name;raw=raw_file(path)
        require(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'] and
                stat.S_IMODE(path.stat().st_mode)==row['mode'], 'Restored seed payload: '+name)
    require(identity(root/'toolchains/profiles/kernel/compiler-rebuilt-2')['sha256']==
        'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78', 'Original seed compiler identity')
    return dict(report=identity(root/'toolchains/report.json'),admission=admission,
        new_compiler_invocations=0,new_native_calls=0)

def main():
    require(len(sys.argv)==2, 'usage: read_linux_atomic32_core_ci_v1.py EVIDENCE_ROOT')
    root=Path(sys.argv[1]).resolve(strict=True);checkout=Path.cwd().resolve()
    frozen=source_readback(root,checkout)
    operation_path=root/'atomic32-core/operation.json'
    operation=json.loads(raw_file(operation_path))
    require(operation['schema']=='heptakernel.atomic32-core-ci-commands.v1' and
            operation['status']=='COMMANDS_COMPLETED_PENDING_INDEPENDENT_READBACK', 'Campaign incomplete')
    require(operation['source_inputs']==frozen and operation['source_inputs_unchanged'] is True,
            'Campaign source custody')
    expected=plans(root,checkout)
    require(len(operation['commands'])==len(expected)==15, 'Campaign command set')
    guards=[]
    for plan,row in zip(expected,operation['commands']):
        require(row['label']==plan['label'] and row['argv']==plan['argv'], 'Campaign command identity')
        require(row['cwd']==str(checkout) and row['started'] is True and row['exit_code']==plan['exit_code'],
                'Campaign command result')
        require(row['timeout_seconds']==plan['timeout_seconds'] and row['timed_out'] is False and
                row['process_group_stopped'] is True, 'Campaign command process closure')
        require(row['stdout_captured'] is row['stderr_captured'] is True, 'Campaign streams captured')
        require(json.loads(raw_file(checked(row['argv_file'])))==row['argv'], 'Campaign raw argv')
        require(raw_file(checked(row['exitcode_file']))==(str(row['exit_code'])+'\n').encode(), 'Campaign terminal record')
        for stream in ('stdout','stderr'):checked(row[stream])
        if 'guard_output' in plan:
            require(row['guard_refused_before_output'] is True and
                row['guard_new_compiler_invocations']==row['guard_new_native_calls']==0, 'Guard result')
            require(not Path(plan['guard_output']).exists(), 'Guard created forbidden output')
            require(raw_file(row['stdout']['path'])==b'' and
                raw_file(row['stderr']['path']).decode()==plan['guard_stderr'], 'Guard exact streams')
            guards.append(dict(label=plan['label'],status='REFUSED_BEFORE_OUTPUT',command=row))
    require(len(guards)==6, 'Six optimization guards')
    seed=verify_seed(root,checkout)
    qualifier=load_module('_atomic32_ci_qualified_provider',checkout/'tools/qualify_hia_kernel_cas32_v1.py')
    provider=qualifier.validate_compiler(root/'provider')
    require(provider['status']=='PASS' and provider['profile']=='hepta.hia.program.kcas32.v1', 'CAS32 provider admission')
    require(provider['new_compiler_invocations']==provider['new_native_subject_invocations']==0,
            'Provider reread executed subject')
    driver=checkout/'tests/test_linux_atomic32_core_v1.py'
    reader=load_module('_atomic32_core_saved_ci_reader',driver)
    variants=[verify_variant(root,checkout,variant,reader) for variant in VARIANTS]
    require([row['status'] for row in variants]==['PASS','CONTROL_REJECTED_PASS','CONTROL_REJECTED_PASS'],
            'Actual correct and two incorrect source outcomes')
    require(qualifier.validate_compiler(root/'provider')==provider, 'Provider changed after component readback')
    require(source_readback(root,checkout)==frozen, 'Source changed during readback')
    report=dict(schema='heptakernel.atomic32-core-ci-campaign-readback.v1',status='PASS',
        campaign='independent-new-github-ci',operation_report=identity(operation_path),seed=seed,
        provider_admission=provider,provider_native_returns=dict(provider['native_returns']),
        variants=variants,optimization_refusals=guards,source_inputs=frozen,
        readback_script=identity(__file__),native_source_reader=identity(driver),
        component_hia_compiler_invocations=6,component_reference_c_compiler_invocations=3,
        component_native_subject_calls=sum(row['observed_subject_calls'] for row in variants),
        component_native_reference_calls=sum(row['observed_reference_calls'] for row in variants),
        actual_return_count_known=True,original_negative_reports_preserved_as_fail=True,
        new_hia_compiler_invocations_during_readback=0,new_c_compiler_invocations_during_readback=0,
        new_native_subject_calls_during_readback=0,new_reference_calls_during_readback=0,
        new_guest_executions=0,default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    path=root/'atomic32-core-readback-report.json'
    with path.open('x') as stream:stream.write(json.dumps(report,sort_keys=True,indent=2)+'\n')
    require(json.loads(raw_file(path))==report, 'Final readback report write')
    print(json.dumps(dict(status='PASS',provider_native_returns=report['provider_native_returns'],
        component_hia_compiler_invocations=6,component_reference_c_compiler_invocations=3,
        observed_subject_calls=report['component_native_subject_calls'],
        observed_reference_calls=report['component_native_reference_calls'],source_error_controls=2,
        optimization_refusals=6,new_native_calls_during_readback=0,new_guest_executions=0),sort_keys=True))

if __name__=='__main__':
    main()
