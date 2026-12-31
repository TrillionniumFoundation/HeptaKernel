set -euo pipefail
root="$HIA_ATOMIC64_UNLESS_CI_ROOT"
llist_make=(make -f tools/linux_llist_v1.mk "HIA_LLIST_PYTHON=$(command -v python3)")
for stage in source build native; do
  label="llist-$stage"
  case "$stage" in
    source) argv=("${llist_make[@]}" check-linux-llist-v1-source) ;;
    build) argv=("${llist_make[@]}" build-linux-llist-v1 "HIA_LLIST_COMPILER_DIR=$root/toolchains/profiles/kernel" "HIA_LLIST_QUALIFICATION_ROOT=$PWD" "HIA_LLIST_BUILD_OUTPUT=$root/llist-build") ;;
    native) argv=("${llist_make[@]}" native-linux-llist-v1 "HIA_LLIST_BUILD_REPORT=$root/llist-build/report.json" "HIA_LLIST_LIBRARY=$root/llist-build/linux-llist.so" "HIA_LLIST_NATIVE_OUTPUT=$root/llist-native") ;;
  esac
  python3 -I -S -B -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${argv[@]}" > "$root/$label.argv.json"
  status=0
  "${argv[@]}" > "$root/$label.stdout" 2> "$root/$label.stderr" || status=$?
  printf '%s\n' "$status" > "$root/$label.exitcode"
  cat "$root/$label.stdout" "$root/$label.stderr"
  test "$status" -eq 0
done
cat > "$root/llist-report-readback.py" <<'PYCODE'
import hashlib,importlib.util,json,os,pathlib,re,shutil,stat,sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Linux llist CI readback requires assertions')

REQUIRED = [
    'src/linux_llist_v1.hepta','tools/author_linux_llist_v1.py',
    'tools/build_linux_llist_v1.py','tools/linux_llist_v1.mk',
    'tests/test_linux_llist_v1.py','compatibility/linux-llist-v1-abi.json',
    'tests/linux_llist_native_v1/native_driver.c',
    'tests/linux_llist_native_v1/reference_transport.c',
    'tests/linux_llist_native_v1/scenario-plan.json',
    'tests/linux_llist_native_v1/scenario_plan.h',
    'tests/linux_llist_native_v1/reference_shim/linux/atomic.h',
    'tests/linux_llist_native_v1/reference_shim/linux/container_of.h',
    'tests/linux_llist_native_v1/reference_shim/linux/export.h',
    'tests/linux_llist_native_v1/reference_shim/linux/kernel.h',
    'tests/linux_llist_native_v1/reference_shim/linux/stddef.h',
    'tests/linux_llist_native_v1/reference_shim/linux/types.h',
    'tests/linux_reference/llist_v1_locked/include/linux/llist.h',
    'tests/linux_reference/llist_v1_locked/lib/llist.c',
]

def identity(path):
    path=pathlib.Path(path)
    assert path==path.resolve(strict=True) and stat.S_ISREG(path.lstat().st_mode)
    before=path.stat();raw=path.read_bytes();after=path.stat()
    def version(st):
        return ':'.join(str(x) for x in (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns))
    assert version(before)==version(after)
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
        mode=stat.S_IMODE(before.st_mode),version=version(before))

def basic(path):
    row=identity(path)
    return {key:row[key] for key in ('path','bytes','sha256')}

def checked(row):
    assert {'path','bytes','sha256'}<=set(row)<=set(identity(row['path']))
    actual=identity(row['path'])
    assert all(actual[key]==value for key,value in row.items())
    return pathlib.Path(row['path']).read_bytes()

def source_readback(root,checkout):
    context=json.loads((root/'context.json').read_bytes())
    assert context['schema']=='heptakernel.atomic64-unless-native-ci.v1'
    assert context['status']=='SOURCE_FREEZE_PASS'
    assert context['source_commit']==context['expected_commit']==os.environ['GITHUB_SHA']
    rows={}
    for name in REQUIRED:
        expected=context['source_inputs'][name];actual=identity(checkout/name)
        assert all(actual[key]==expected[key] for key in ('path','bytes','sha256','mode'))
        raw=(checkout/name).read_bytes()
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==expected['git_blob_sha1']
        retained=root/'sources'/name
        assert retained.read_bytes()==raw and stat.S_IMODE(retained.stat().st_mode)==expected['mode']
        rows[name]=expected
    return rows

def verify_component(build_path,native_path,checkout):
    build_path=build_path.resolve(strict=True);native_path=native_path.resolve(strict=True)
    native_dir=native_path.parent;build_dir=build_path.parent
    build=json.loads(build_path.read_bytes());native=json.loads(native_path.read_bytes())
    assert build['schema']=='heptakernel.linux-llist-build.v1' and build['status']=='PASS'
    assert build['hia_compiler_invocations']==2
    assert build['native_subject_calls']==build['guest_executions']==0
    assert build['public_exports']==['f'+str(i) for i in range(8)] and build['locked_cmpxchg_sites']==13
    assert build['default_runtime_adopted'] is False and build['full_linux_acceptance']=='HOLD'
    assert native['schema']=='heptakernel.linux-llist-native-qualification.v1'
    assert native['status']==native['candidate_functional_result']=='PASS' and native['variant']=='correct'
    assert native['native_qualified'] is native['actual_return_count_known'] is True
    assert native['all_original_inputs_unchanged'] is True and native['first_counterexample'] is None
    assert native['hia_compiler_invocations']==native['guest_executions']==0
    assert native['c_compiler_invocations']==2 and native['native_driver_invocations']==1
    assert native['runtime_integrated'] is False and native['full_linux_acceptance']=='HOLD'
    assert build['source']==basic(checkout/'src/linux_llist_v1.hepta')
    assert build['library']==basic(build_dir/'linux-llist.so')
    for key in ('source','library','object','library_text','compiler','compiler_stdin'):
        checked(build[key])
    assert checked(build['compiler_stdin'])==checked(build['source'])

    captured=native['captured_inputs']
    for relative,pair in captured.items():
        name=pathlib.PurePosixPath(relative)
        assert not name.is_absolute() and '..' not in name.parts and str(name)==relative
        assert pathlib.Path(pair['captured'])==native_dir/'inputs'/relative
        original=checked(pair['original'])
        copied=pathlib.Path(pair['captured'])
        assert identity(copied)['mode']==0o400 and copied.read_bytes()==original
    assert captured['build-report.json']['original']==identity(build_path)
    for key in ('library','object','library_text','compiler','compiler_stdin'):
        label={'library_text':'library-text','compiler_stdin':'compiler-stdin'}.get(key,key)
        original=captured['build-proof/'+label]['original']
        assert {k:original[k] for k in ('path','bytes','sha256')}==build[key]
    for key in ('source_input','builder_input','original_validator','original_lock','qualification_report'):
        for side in ('original','retained'):
            row=build[key][side];original=captured['build-proof/'+key+'/'+side]['original']
            assert {k:original[k] for k in ('path','bytes','sha256')}==row
        assert checked(build[key]['original'])==checked(build[key]['retained'])
    assert build['source_input']['original']==build['source']
    assert build['builder_input']['original']==basic(checkout/'tools/build_linux_llist_v1.py')
    for name,pair in build['qualification_artifacts'].items():
        for side in ('original','retained'):
            original=captured['build-proof/qualification_artifacts/'+name+'/'+side]['original']
            assert {k:original[k] for k in ('path','bytes','sha256')}==pair[side]
        assert checked(pair['original'])==checked(pair['retained'])
    assert build['compiler']['sha256']==build['compiler_qualification']['artifacts']['compiler-rebuilt-2']
    assert checked(build['compiler'])==checked(build['qualification_artifacts']['compiler-rebuilt-2']['original'])
    for name,row in build['tools'].items():
        original=captured['build-proof/tools/'+name]['original']
        assert {k:original[k] for k in ('path','bytes','sha256')}==row

    assert [row['label'] for row in build['commands']]==[
        'compile-0','compile-1','undefined','object-disassembly','link','library-exports','library-text']
    for row in build['commands']:
        assert row['started'] is True and row['exit_code']==0 and row['timed_out'] is False
        for channel in ('stdout','stderr'):
            checked(row[channel])
            original=captured['build-proof/commands/'+row['label']+'.'+channel]['original']
            assert {k:original[k] for k in ('path','bytes','sha256')}==row[channel]
        if row['label'].startswith('compile-'):
            assert row['argv']==[build['compiler']['path']] and row['environment']=={'PATH':''}
            assert row['stdin']==build['compiler_stdin']
            assert checked(row['stdout'])==checked(build['object'])
    assert checked(build['commands'][2]['stdout'])==b''

    retained_sources=[name for name in REQUIRED if name.startswith('tests/') or name.startswith('compatibility/')]
    for name in retained_sources:
        assert captured['source-tree/'+name]['original']==identity(checkout/name)
    test_path=checkout/'tests/test_linux_llist_v1.py'
    spec=importlib.util.spec_from_file_location('llist_saved_ci_reader',test_path)
    reader=importlib.util.module_from_spec(spec);spec.loader.exec_module(reader)
    # Only the existing decoder functions run here. No native launcher, compiler or main is called.
    schedule_path=checkout/'tests/linux_llist_native_v1/scenario-plan.json'
    schedule=json.loads(schedule_path.read_bytes())
    reader.validate_schedule(schedule,(checkout/'tests/linux_llist_native_v1/scenario_plan.h').read_bytes())
    assert native['schedule']==dict(bytes=identity(schedule_path)['bytes'],sha256=identity(schedule_path)['sha256'],
        sequential_calls=51,private_data_controls=2,concurrency_modes=['mpsc-del-first','mpmc-del-all'])
    abi_raw=(checkout/'compatibility/linux-llist-v1-abi.json').read_bytes()
    assert native['caller_contract']==dict(bytes=len(abi_raw),sha256=hashlib.sha256(abi_raw).hexdigest(),
        git_blob_sha1=hashlib.sha1(b'blob '+str(len(abi_raw)).encode()+b'\0'+abi_raw).hexdigest())
    assert len(abi_raw)==4856 and native['caller_contract']['git_blob_sha1']=='bb4ee714315d215bc63108fe3ccf39b0d95be76d'
    candidate_image=reader.elf(checked(build['library']),reader.PUBLIC)
    reference=native['compiled_c_transport']
    assert reference['original_c_bodies_unmodified'] is True
    assert reference['reference']==identity(native_dir/'reference.so')
    assert reference['driver']==identity(native_dir/'native-driver')
    reference_image=reader.elf(checked(reference['reference']),['ref_f'+str(i) for i in range(8)]+
        ['llist_del_first','llist_del_first_this','llist_reverse_order'])
    assert reference_image==reference['reference_image']
    assert native['admitted_completed_build']==dict(report_sha256=identity(build_path)['sha256'],
        source_sha256=build['source']['sha256'],hia_compiler_invocations=2,build_native_subject_calls=0,
        library=candidate_image,fresh_native_runner_hia_compiler_invocations=0)
    assert (identity(build['library_text']['path'])['bytes'],build['library_text']['sha256'])==(
        candidate_image['text_bytes'],candidate_image['text_sha256'])

    assert [row['label'] for row in native['commands']]==['compile-reference','compile-driver','native']
    for row in native['commands']:
        assert row['started'] is True and row['exit_code']==0 and row['timed_out'] is False
        assert row['cwd']==str(native_dir) and row['environment']=={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C'}
        for channel in ('stdout','stderr'):checked(row[channel])
    support=native_dir/'inputs/source-tree/tests/linux_llist_native_v1'
    original=native_dir/'inputs/source-tree/tests/linux_reference/llist_v1_locked'
    cc=captured['tools/c-compiler']['original']['path']
    assert native['commands'][0]['argv']==[
        cc,'-std=gnu11','-O2','-fPIC','-fno-strict-aliasing','-fno-stack-protector','-shared',
        '-nostdlib','-Wl,-Bsymbolic,--no-undefined,-z,noexecstack',
        '-I'+str(support/'reference_shim'),'-I'+str(original/'include'),
        str(original/'lib/llist.c'),str(support/'reference_transport.c'),'-o',str(native_dir/'reference.so')]
    assert native['commands'][1]['argv']==[
        cc,'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-fno-strict-aliasing','-pthread',
        str(support/'native_driver.c'),'-ldl','-o',str(native_dir/'native-driver')]
    argv=native['commands'][2]['argv']
    assert len(argv)==4 and argv[0]==str(native_dir/'native-driver') and argv[3]==str(native_dir/'driver')
    assert argv[1]!=argv[2] and all(re.fullmatch(r'/proc/self/fd/[0-9]+',value) for value in argv[1:3])
    summary=json.loads((native_dir/'driver/summary.json').read_bytes())
    assert json.loads(checked(native['commands'][2]['stdout']))==summary
    assert checked(native['commands'][2]['stderr'])==b''
    raw_readback=reader.verify_driver(native_dir/'driver',schedule,'correct',
        dict(candidate=candidate_image,reference=reference_image))
    assert raw_readback==native['independent_persisted_readback']==json.loads((native_dir/'readback.json').read_bytes())
    assert raw_readback['status']=='PASS' and raw_readback['native_qualified'] is True
    assert raw_readback['persisted_raw_evidence_read_back'] is True and raw_readback['new_native_calls_during_readback']==0
    assert raw_readback['sequential']['calls_per_side']==51 and raw_readback['sequential']['data_controls']==2
    assert len(raw_readback['phases'])==4
    assert [(r['phase'],r['side'],r['name']) for r in raw_readback['phases']]==[
        (0,'reference','mpsc-del-first'),(0,'candidate','mpsc-del-first'),
        (1,'reference','mpmc-del-all'),(1,'candidate','mpmc-del-all')]
    for side,total in (('candidate','candidate_native_calls_returned'),('reference','reference_c_calls_returned')):
        phases=[r for r in raw_readback['phases'] if r['side']==side]
        assert sum(r['nodes'] for r in phases)==8192 and all(r['nodes']==4096 for r in phases)
        assert type(native[total]) is int and native[total]>0
        assert native[total]==raw_readback[total]==summary[total]==51+sum(r['returned_calls'] for r in phases)

    assert native['artifact_index']==identity(native_dir/'artifact-index.json')
    index=json.loads(checked(native['artifact_index']))
    assert index['schema']=='heptakernel.linux-llist-native-artifacts.v1'
    inventory={}
    for row in index['files']:
        relative=row['relative'];name=pathlib.PurePosixPath(relative)
        assert not name.is_absolute() and '..' not in name.parts and str(name)==relative and relative not in inventory
        assert pathlib.Path(row['path'])==native_dir/relative
        expected={key:value for key,value in row.items() if key!='relative'}
        assert identity(native_dir/relative)==expected
        inventory[relative]=expected
    actual={str(p.relative_to(native_dir)) for p in native_dir.rglob('*') if p.is_file() and p not in (
        native_path,native_dir/'artifact-index.json')}
    assert actual==set(inventory)
    for pair in captured.values():
        assert identity(pair['original']['path'])==pair['original']
        assert pathlib.Path(pair['captured']).read_bytes()==checked(pair['original'])
    return dict(build_report=basic(build_path),native_report=basic(native_path),
        artifact_index=native['artifact_index'],native_summary=basic(native_dir/'driver/summary.json'),
        retained_artifact_files=len(inventory),source_reader=basic(test_path),
        subject_library=build['library'],reference_library=reference['reference'],
        observed_candidate_calls=native['candidate_native_calls_returned'],
        observed_reference_calls=native['reference_c_calls_returned'],
        persisted_raw_readback=raw_readback,admitted_build_hia_compiler_invocations=2,
        admitted_native_c_compiler_invocations=2,admitted_native_driver_invocations=1)

def main():
    root=pathlib.Path(sys.argv[1]).resolve(strict=True);checkout=pathlib.Path.cwd().resolve()
    frozen=source_readback(root,checkout)
    result=verify_component(root/'llist-build/report.json',root/'llist-native/report.json',checkout)
    prefix=['make','-f','tools/linux_llist_v1.mk','HIA_LLIST_PYTHON='+shutil.which('python3')]
    expected={
        'llist-source':prefix+['check-linux-llist-v1-source'],
        'llist-build':prefix+['build-linux-llist-v1','HIA_LLIST_COMPILER_DIR='+str(root/'toolchains/profiles/kernel'),
            'HIA_LLIST_QUALIFICATION_ROOT='+str(checkout),'HIA_LLIST_BUILD_OUTPUT='+str(root/'llist-build')],
        'llist-native':prefix+['native-linux-llist-v1','HIA_LLIST_BUILD_REPORT='+str(root/'llist-build/report.json'),
            'HIA_LLIST_LIBRARY='+str(root/'llist-build/linux-llist.so'),'HIA_LLIST_NATIVE_OUTPUT='+str(root/'llist-native')],
    }
    commands={}
    for label,argv in expected.items():
        assert json.loads((root/(label+'.argv.json')).read_bytes())==argv
        assert (root/(label+'.exitcode')).read_text()=='0\n'
        commands[label]={name:basic(root/(label+'.'+name)) for name in ('argv.json','exitcode','stdout','stderr')}
    assert source_readback(root,checkout)==frozen
    report=dict(schema='heptakernel.llist-ci-readback.v1',status='PASS',**result,
        source_inputs=frozen,make_commands=commands,readback_script=basic(pathlib.Path(__file__).resolve()),
        actual_return_count_known=True,new_hia_compiler_invocations=0,new_c_compiler_invocations=0,
        new_native_subject_calls=0,new_reference_c_calls=0,new_guest_executions=0,
        source_error_controls_executed_in_this_ci=0,optimization_refusal_controls_executed_in_this_ci=0,
        runtime_integrated=False,full_linux_acceptance='HOLD')
    (root/'llist-readback-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status='PASS',observed_candidate_calls=report['observed_candidate_calls'],
        observed_reference_calls=report['observed_reference_calls'],new_native_subject_calls=0,new_guest_executions=0)))

if __name__=='__main__':
    main()
PYCODE
label=llist-readback
argv=(python3 -I -S -B "$root/llist-report-readback.py" "$root")
python3 -I -S -B -c 'import json,sys; print(json.dumps(sys.argv[1:]))' "${argv[@]}" > "$root/$label.argv.json"
status=0
"${argv[@]}" > "$root/$label.stdout" 2> "$root/$label.stderr" || status=$?
printf '%s\n' "$status" > "$root/$label.exitcode"
cat "$root/$label.stdout" "$root/$label.stderr"
test "$status" -eq 0
