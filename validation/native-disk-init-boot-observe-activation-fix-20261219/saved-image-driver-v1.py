#!/usr/bin/env python3
import ast,hashlib,json,subprocess,sys
from pathlib import Path
ROOT=Path('/home/qq/heptakernel-runtime100-951e7f116f9f')
FAILED=ROOT/'build/import-prepare-runtime/revisions/20261220T011939Z-2d639de3d2aa/build'
OUTPUT=Path('/home/qq/heptakernel-boot-observe100-951e7f116f9f/build/runtime100-activation-binding-fix-v1')
SOURCE_COMMIT='6ecc1e90e29ef065b6a0885526fdd034226fe293'
BINDING='def activation_start_binding(linked,boot,symbols):\n    """Bind activation, its full-width refusal and the complete HIA RSP observation."""\n    site=symbols[\'activation_start_arguments_site\']\n    assert site==symbols[\'descriptor_activate_site\']\n    arguments=(b\'\\x48\\x8d\\x3d\'+struct.pack(\'<i\',symbols[\'activation_state\']-(site+7))+\n        b\'\\xbe\'+struct.pack(\'<I\',32)+\n        b\'\\x48\\x8d\\x15\'+struct.pack(\'<i\',symbols[\'idt_ptr\']-(site+19))+\n        b\'\\xb9\'+struct.pack(\'<I\',0x20))\n    called=symbols[\'activation_start_call_site\'];returned=symbols[\'activation_start_call_return\']\n    assert len(arguments)==24 and site+len(arguments)==called and called+5==returned\n    call=b\'\\xe8\'+struct.pack(\'<i\',symbols[native.EXPORTS[\'activation_start\']]-returned)\n    guard=b\'\\x48\\x85\\xc0\\x0f\\x85\'+struct.pack(\'<i\',symbols[\'fatal_status\']-(returned+9))\n    capture=symbols[\'memory_rsp_capture_site\']\n    assert returned+len(guard)==symbols[\'activation_start_guard_return\']==symbols[\'descriptor_activate_return\']==capture\n    observation=boot_observe_site_binding(linked,boot,symbols,\'memory_rsp\')\n    observed=bytes.fromhex(observation[\'argument_bytes_hex\']+observation[\'call_bytes_hex\']+\n        observation[\'status_guard_bytes_hex\'])\n    assert capture+len(observed)==symbols[\'memory_arguments_site\']\n    names=(\'activation_start_arguments_site\',\'descriptor_activate_site\',\'activation_start_call_site\',\n        \'activation_start_call_return\',\'activation_start_guard_return\',\'descriptor_activate_return\',\n        \'memory_rsp_capture_site\',\'memory_arguments_site\',\'activation_state\',\'idt_ptr\',\'runtime_state\',\n        \'fatal_status\',native.EXPORTS[\'activation_start\'])\n    removed={name+suffix for name in (\'idt_activate\',\'tss_activate\') for suffix in\n        (\'_arguments_site\',\'_call_site\',\'_call_return\',\'_guard_return\')}\n    assert not removed&set(symbols)\n    for path in (linked,boot):\n        parsed=elf(Path(path).read_bytes());section=parsed[\'sections\'][\'.text\']\n        assert all(parsed[\'symbols\'][name][\'value\']==symbols[name] for name in names)\n        assert not removed&set(parsed[\'symbols\'])\n        for address,wanted in ((site,arguments),(called,call),(returned,guard),(capture,observed)):\n            at=address-section[\'address\']\n            assert at>=0 and section[\'data\'][at:at+len(wanted)]==wanted,(address,wanted.hex())\n    return dict(native_export=native.EXPORTS[\'activation_start\'],\n        terminal_exports=[native.EXPORTS[\'idt_activate\'],native.EXPORTS[\'tss_activate\']],\n        argument_bytes_hex=arguments.hex(),call_bytes_hex=call.hex(),\n        status_guard_bytes_hex=guard.hex(),memory_rsp_capture_bytes_hex=observed.hex(),\n        memory_rsp_value_capture_bytes_hex=observation[\'value_capture_bytes_hex\'],\n        memory_rsp_observation=observation,memory_rsp_observation_owned_by_hia=True,\n        observation_root_bytes=32,idtr_scalar=symbols[\'idt_ptr\'],selector_scalar=0x20,\n        machine_argument_words=4,status_bits=64,terminal_status_bits=64,\n        observation_count_and_status_owned_by_hia=True,assembly_observation_publications=False,\n        assembly_direct_terminal_calls=0,idt_then_tss_order_owned_by_hia=True,\n        descriptor_constructor_success_required=True,memory_rsp_capture_only_after_zero=True,\n        constructor_order_requires_boot_policy_binding=True)\n\n\n'
CONTROLS='def transport_controls(paths,symbols,output):\n    controls=[];arguments=symbols[\'activation_start_arguments_site\'];returned=symbols[\'activation_start_call_return\']\n    targets=((\'observation-opcode\',arguments),(\'observation-root\',arguments+3),(\'observation-length\',arguments+8),\n        (\'idtr-width\',arguments+12),(\'idtr-root\',arguments+15),(\'selector\',arguments+20),\n        (\'call-opcode\',symbols[\'activation_start_call_site\']),(\'native-target\',symbols[\'activation_start_call_site\']+1),\n        (\'status-width\',returned),(\'status-refusal\',returned+5),\n        (\'rsp-capture-width\',symbols[\'memory_rsp_capture_site\']),(\'rsp-capture-root\',symbols[\'memory_rsp_capture_site\']+6))\n    for index,path in enumerate(paths):\n        raw=path.read_bytes();parsed=runtime.elf(raw);section=parsed[\'sections\'][\'.text\']\n        for name,address in targets:\n            changed=bytearray(raw);offset=section[\'offset\']+address-section[\'address\']\n            assert section[\'offset\']<=offset<section[\'offset\']+section[\'size\'];changed[offset]^=1\n            target=output/f\'{parsed["bits"]}-{name}.elf\';target.write_bytes(changed)\n            pair=list(paths);pair[index]=target\n            reject(f\'{parsed["bits"]}-{name}\',lambda:runtime.activation_start_binding(*pair,symbols),controls)\n    names=(\'activation_start_arguments_site\',\'descriptor_activate_site\',\'activation_start_call_site\',\n        \'activation_start_call_return\',\'activation_start_guard_return\',\'descriptor_activate_return\',\n        \'memory_rsp_capture_site\',\'memory_arguments_site\',\'activation_state\',\'idt_ptr\',\'runtime_state\',\'fatal_status\',component.EXPORT)\n    for name in names:\n        changed=dict(symbols);changed[name]+=1\n        reject(\'symbol-\'+name,lambda:runtime.activation_start_binding(*paths,changed),controls)\n    for stem in (\'idt_activate\',\'tss_activate\'):\n        for suffix in (\'_arguments_site\',\'_call_site\',\'_call_return\',\'_guard_return\'):\n            name=stem+suffix;changed=dict(symbols);changed[name]=arguments\n            reject(\'old-provider-site-\'+name,lambda:runtime.activation_start_binding(*paths,changed),controls)\n    assert len(controls)==45\n    return controls\n\n\n'
CANDIDATE_TEST_SHA='59a27ce167c5366e71e5a7c1341f977c47e9ba788c398a137121ab3b1cf116fa'
def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def clean():
    assert subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()==SOURCE_COMMIT
    subprocess.run(['git','diff','--exit-code'],cwd=ROOT,check=True)
    subprocess.run(['git','diff','--cached','--exit-code'],cwd=ROOT,check=True)
clean();OUTPUT.mkdir(parents=True,exist_ok=False)
report=dict(schema='heptakernel.runtime100-activation-saved-image-recheck.v1',status='FAIL',
    original_failed_source_commit=SOURCE_COMMIT,candidate_source_commit=None,
    candidate_function_recheck_only=True,native_executions=0,guest_executions=0,
    changed_image_executions=0,full_runtime_qualified=False,full_linux_acceptance='HOLD')
try:
    sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
    import build_disk_init_runtime as runtime
    import test_disk_init_activation_start_runtime_binding as tests
    source_inputs={name:identity(ROOT/name) for name in (
        'tools/build_disk_init_runtime.py','tests/test_disk_init_activation_start_runtime_binding.py',
        'tests/disk_init_boot_observe_transport_binding.py','arch/x86_64/disk_init_boot.S')}
    native_path=FAILED/'native/report.json';native=json.loads(native_path.read_bytes())
    assert native['linked_object_count']==100 and len(native['object_paths'])==100
    link_path=FAILED/'link-report.json';link=json.loads(link_path.read_bytes())
    paths=[Path(link[name]['path']) for name in ('linked','image')]
    assert paths==[FAILED/'guest.elf',FAILED/'guest32.elf']
    assert identity(paths[0])['sha256']=='ddfc4bcf3467ddf61f35e1ae8aaee5106a20994e0a21991c879ca648d1f47ba6'
    for name,path in zip(('linked','image'),paths,strict=True):assert identity(path)==link[name]
    inputs=[*paths,native_path,link_path,*map(Path,native['object_paths'])]
    before={str(path):identity(path) for path in inputs}
    for path,digest in zip(native['object_paths'],native['object_sha256'],strict=True):assert identity(path)['sha256']==digest
    physical=runtime.physical_binding(paths[0]);symbols=physical['symbols']
    try:runtime.activation_start_binding(*paths,symbols)
    except AssertionError as error:report['original_activation_binding_failure_reproduced']=repr(error)
    else:raise AssertionError('Original failure did not reproduce')
    for name,text,namespace in [('activation_start_binding',BINDING,runtime.__dict__),('transport_controls',CONTROLS,tests.__dict__)]:
        parsed=ast.parse(text);assert len(parsed.body)==1 and isinstance(parsed.body[0],ast.FunctionDef) and parsed.body[0].name==name
        (OUTPUT/(name+'.py.txt')).write_text(text)
        exec(compile(text,'<candidate-'+name+'>','exec'),namespace)
    binding=runtime.activation_start_binding(*paths,symbols)
    observer=runtime.boot_observe_binding(*paths,symbols)
    assert binding['memory_rsp_observation']==observer['calls']['memory_rsp']
    rsp=binding['memory_rsp_observation']
    assert binding['memory_rsp_observation_owned_by_hia'] is True
    assert rsp['event']==2 and rsp['root_bytes']==[512] and rsp['status_bits']==64
    assert binding['memory_rsp_value_capture_bytes_hex']==rsp['value_capture_bytes_hex']=='4889e1'
    assert binding['memory_rsp_capture_bytes_hex']==rsp['argument_bytes_hex']+rsp['call_bytes_hex']+rsp['status_guard_bytes_hex']
    assert len(bytes.fromhex(binding['memory_rsp_capture_bytes_hex']))==34
    assert rsp['guard_return']==symbols['memory_arguments_site']
    policy=runtime.boot_policy_binding(*paths,symbols)
    assert policy['descriptors']['activation_coordinator']==binding
    assert policy['descriptors']['activation_only_after_success']
    calls=runtime.call_binding(*paths,symbols);assert len(calls)==34
    layer=tests.activation_start_layer(native);assert layer['linked_object_count']==93
    controls=[];key='preserved_stop_start_runtime_report'
    for label,field,value in (('predecessor-digest','sha256','0'*64),('predecessor-size','bytes',layer[key]['bytes']+1),('predecessor-path','path',str(OUTPUT/'missing.json'))):
        changed=dict(layer);changed[key]=dict(layer[key]);changed[key][field]=value
        tests.reject(label,lambda:tests.owner.read_preserved_runtime(changed),controls)
    controls.extend(tests.transport_controls(paths,symbols,OUTPUT))
    controls.extend(tests.native_controls(layer,paths,OUTPUT,bootcall_inputs=runtime.native.bootcall_inputs(native)))
    controls.extend(tests.physical_controls(physical))
    controls.extend(tests.constructor_controls(paths,symbols,OUTPUT))
    assert len(controls)==81 and all(row['status']=='REJECT' and row['executed'] is False for row in controls)
    assert {str(path):identity(path) for path in inputs}==before
    assert {name:identity(ROOT/name) for name in source_inputs}==source_inputs
    clean()
    report.update(status='PASS',native_objects=100,assembly_call_sites=34,rejected_controls=81,
        control_groups=dict(predecessor=3,transport=45,native=14,physical=15,constructor=4),controls=controls,
        full_observer_transport_bound=True,activation=binding,boot_observe=observer,
        failed_artifact_inputs=before,original_source_inputs=source_inputs,
        candidate_binding_function=identity(OUTPUT/'activation_start_binding.py.txt'),
        candidate_transport_controls_function=identity(OUTPUT/'transport_controls.py.txt'),
        candidate_test_source_sha256=CANDIDATE_TEST_SHA,
        original_artifacts_unchanged=True,original_failed_checkout_unchanged=True)
except BaseException as error:
    report.update(error_type=type(error).__name__,error=str(error));raise
finally:
    (OUTPUT/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
print(json.dumps(dict(status=report['status'],native_objects=100,assembly_call_sites=34,
    rejected_controls=report['rejected_controls'],control_groups=report['control_groups'],
    full_observer_transport_bound=True,native_executions=0,guest_executions=0,
    report=identity(OUTPUT/'report.json')),sort_keys=True),flush=True)
