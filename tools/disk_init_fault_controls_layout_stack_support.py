# SPDX-License-Identifier: GPL-2.0-only
"""Bind both unchanged loader/layout mains and their full ordinary graphs."""
from pathlib import Path
import re
import disk_init_fault_controls_matrix_support as roles
import disk_init_fault_controls_native_support as native
import disk_init_fault_controls_descriptors_support as boot
import disk_init_fault_controls_layout_stack_trace as trace

ROOT = Path(__file__).resolve().parents[1]
require, identity, read = roles.require, roles.identity, roles.read_receipt
CONSUMERS = (
    ('layout','test-native-disk-init-elf-layout','tests/test_disk_init_elf_layout.py','DISK_INIT_ELF_LAYOUT_TEST_OUTPUT','boot_graph'),
    ('stack','test-native-disk-init-start-stack','tests/test_disk_init_start_stack.py','DISK_INIT_START_STACK_TEST_OUTPUT','ordinary_graph'),
)


def recipe(root, row):
    _,target,script,variable,_ = row
    text = (Path(root)/'tools/disk_init_runtime.mk').read_text().replace('\\\n',' ')
    found = re.findall(r'^'+re.escape(target)+r':([^\n]*)\n((?:\t[^\n]*\n)+)',text,re.M)
    wanted = f'$(disk_init_runtime_consumer) {script} --runtime-report "$(disk_init_runtime_report)" --output "$({variable})"'
    require(len(found)==1 and found[0][0].split()==['disk-init-runtime'] and
        ' '.join(found[0][1].split())==wanted, 'Original complete target recipe changed: '+target)
    return dict(prerequisites=['disk-init-runtime'],command=wanted)


def select(path):
    candidate,matrix,built,_,prior = boot.select(path)
    original = Path(prior['original_root']); base = roles.strict_json(read(prior['runtime_selection']['baseline_report']))
    observers,bindings,graphs,sources = {},{},{},dict(prior['source_roles'])
    wrapper = roles.load_module('_layout_stack_original_wrapper',original/native.ORIGINAL_WRAPPER)
    require(wrapper.ROOT == original and wrapper.retained is candidate.runtime, 'Original wrapper belongs to another source tree')
    for row in CONSUMERS:
        kind,target,script,_,graph_role = row
        require((original/script).read_bytes()==(ROOT/script).read_bytes(), 'Original main changed: '+script)
        observer = roles.load_module('_layout_stack_original_'+kind,original/script)
        require(observer.ROOT==original and observer.runtime is candidate.runtime, 'Original main has another runtime verifier')
        observers[kind] = observer
        graph = base['native'][graph_role]
        objects = native.bind_component(graph,'usercopy_providers_report',built['executable']['executable_binding']['images'][0]['native'])
        owner = base['native']['boot_policy' if kind=='layout' else 'init_stack']['native']
        require(sum(item['object']['path']==owner['path'] and item['object']['sha256']==owner['object_sha256']
            for item in objects)==1 and len(objects)==graph['prelink']['objects'], 'Complete owner graph is not bound')
        library=identity(graph['linked']['path'])
        require(library['sha256']==graph['linked']['shared_sha256'], 'Original linked library changed')
        graphs[kind]=dict(role=graph_role,graph=graph,owner=owner,library=library,objects=objects)
        require(target in prior['workflow']['targets'] and recipe(original,row)==recipe(ROOT,row), 'Original target role changed')
        for p in boot.module_sources(observer,original)|boot.module_sources(wrapper,original)|set(candidate.runtime.source_paths()):
            relative=str(p.relative_to(original))
            if relative!='tools/disk_init_runtime.mk':
                require(p.read_bytes()==(ROOT/relative).read_bytes(), 'Original dependency differs from reviewed source: '+relative)
            sources[relative]=identity(p)
        bindings[kind]={str(p.relative_to(original)):identity(p) for p in (Path(wrapper.__file__),wrapper.MAKEFILE,
            original/script,Path(wrapper.retained.__file__),Path(wrapper.candidate.__file__),Path(wrapper.selection.__file__))}
    selected=dict(schema='heptakernel.disk-init-fault-controls-layout-stack-selection.v1',boot_selection=prior,
        original_root=str(original),source_roles=dict(sorted(sources.items())),wrapper_sources=bindings,graphs=graphs,
        original_recipes={row[0]:recipe(original,row) for row in CONSUMERS},original_main_required=True,
        candidate_native_objects=102,guest_credit_transferred=False,runtime_qualified=False,
        selection_adapter=identity(__file__))
    selected['protected_output_roots']=sorted(set(prior['protected_output_roots'])|set(boot.protected_output_roots(selected)))
    return candidate,matrix,built,observers,selected


def source_inputs(candidate,matrix,built,runner,selected):
    result=boot.source_inputs(candidate,matrix,built,runner,selected['boot_selection'])
    for row in selected['source_roles'].values():result[row['path']]=row
    for path in (Path(__file__),Path(trace.__file__)):
        result[str(path.resolve())]=identity(path)
    return dict(sorted(result.items()))


def command(row,selected,python,output):
    original=Path(selected['original_root']); baseline=selected['boot_selection']['runtime_selection']['baseline_report']['path']
    return [python,'-I','-S','-B',str(original/native.ORIGINAL_WRAPPER),'--profile','frozen-open',
        '--profile-report',baseline,'--',str(original/row[2]),'--runtime-report',baseline,'--output',str(output)]


def process_result(launch,summary):
    require(type(launch['pid']) is int and launch['pid']>0,'Original process id is invalid')
    raw=read(launch['stdout'])
    require(not read(launch['stderr']) and raw.endswith(b'\n') and len(raw.splitlines())==2,'Original terminal records differ')
    ordinary,wrapper=[roles.strict_json(line) for line in raw.splitlines()]
    require(ordinary==summary and all(type(v) is int for k,v in ordinary.items() if k!='status') and
        wrapper==dict(schema='heptakernel.disk-init-runtime-profile-consumer.v1',status='PASS',profile='frozen-open',
            consumer_status='PASS',runtime_qualified=False,guest_credit_transferred=False) and
        wrapper['runtime_qualified'] is False and wrapper['guest_credit_transferred'] is False,
        'Original summary or wrapper scope differs')


def control_readback(observer,report,directory,selected):
    source=read(selected['source_roles']['src/disk_init_start_stack.hepta'])
    require([r['name'] for r in report['controls']]==[r[0] for r in trace.CONTROLS], 'Stack control catalog changed')
    compiler=selected['boot_selection']['control_compiler']; results=[]
    for row,(name,old,new) in zip(report['controls'],trace.CONTROLS,strict=True):
        folder=directory/('control-'+name); part=row['native']; linked=row['shared_library']
        expected_source=source.replace(old,new,1); path=folder/(name+'.o')
        require(source.count(old)==1 and row['source_change']==dict(before=old.decode(),after=new.decode()) and
            (folder/(name+'.hepta')).read_bytes()==expected_source and
            part['path']==str(path) and linked['path']==str(folder/'control.so') and
            part['source_sha256']==trace.sha(expected_source) and part['compiler_sha256']==compiler['sha256'] and
            type(part['empty_PATH_identical_compiles']) is int and part['empty_PATH_identical_compiles']==2,
            'Original stack mutation source or compilation role differs')
        raw=path.read_bytes()
        require(trace.sha(raw)==part['object_sha256'],'Stack mutation object changed')
        for ordinal in range(2):
            require((folder/(name+f'.compile-{ordinal}.stdout')).read_bytes()==raw,'Repeated compiler output changed')
            (folder/(name+f'.compile-{ordinal}.stderr')).read_bytes()
        image=observer.runtime.elf(raw); text=image['sections']['.text']['data']; library=observer.runtime.elf(read(linked))
        require(len(text)==part['text_bytes'] and trace.sha(text)==part['text_sha256'] and
            library['sections']['.text']['data']==text and observer.runtime.native.unified.strict.abi_records(path)==part['abi'] and
            not (folder/'link.stdout').read_bytes() and not (folder/'link.stderr').read_bytes(), 'Stack control whole native text changed')
        require(len(row['commands'])==1 and row['commands'][0]['argv']==
            ['ld','-shared','-z','noexecstack','-o',str(folder/'control.so'),str(path)] and
            type(row['commands'][0]['exit']) is int and row['commands'][0]['exit']==0 and
            row['commands'][0]['cwd']==selected['original_root'] and row['commands'][0]['environment'] is None and
            row['commands'][0]['input_sha256'] is None and
            row['commands'][0]['stdout']==str(folder/'link.stdout') and row['commands'][0]['stderr']==str(folder/'link.stderr') and
            row['commands'][0]['stdout_sha256']==row['commands'][0]['stderr_sha256']==trace.sha(b'') and
            roles.strict_json((folder/'commands.json').read_bytes())==row['commands'],'Original control linker command differs')
        before,good,wrong=trace.mutant_roots(name)
        trace.allocation_ranges(row['allocation_ranges'],list(map(len,before)))
        require(row['detected'] is True and row['expected_sha256']==[trace.sha(v) for v in good] and
            row['observed_sha256']==[trace.sha(v) for v in wrong], 'Stack mutation independent output hashes differ')
        results.append(dict(name=name,native=identity(path),library=linked,complete_compiler_outputs_compared=2,
            output_hashes_independently_replayed=True,complete_output_roots_retained=False))
    return results


def check_original(row,observer,directory,selected):
    kind,target,script,_,_=row; directory=Path(directory).resolve()
    report_path=directory/'report.json'; report=roles.strict_json(report_path.read_bytes())
    selection_path=directory.with_name(directory.name+'-selection.json'); receipt=roles.strict_json(selection_path.read_bytes())
    baseline=selected['boot_selection']['runtime_selection']['baseline_report']; argv=command(row,selected,'/unused/python',directory)
    require(receipt['schema']=='heptakernel.disk-init-runtime-profile-consumer.v1' and
        receipt['status']==receipt['consumer_status']==report['status']=='PASS' and receipt['profile']=='frozen-open' and
        receipt['consumer']==selected['source_roles'][script] and receipt['profile_report']==receipt['runtime_report']==baseline and
        receipt['consumer_report']==identity(report_path) and receipt['output']==str(directory) and
        receipt['native_linked_object_count']==101 and receipt['argv']==argv[argv.index('--')+1:] and
        receipt['image']==selected['boot_selection']['baseline_image'] and
        receipt['argument_binding']==dict(runtime_components={'runtime-report':baseline},independent_input_reports={}) and
        receipt['source_inputs']==selected['wrapper_sources'][kind] and
        receipt['consumer_runtime_qualified'] is False and receipt['selection'] is None and receipt['selected_open'] is None and
        receipt['full_linux_acceptance']=='HOLD' and
        all(receipt[k] is True for k in ('original_consumer_main_executed','full_runtime_preflight_and_readback',
            'selection_restored','consumer_sources_and_argument_receipts_reread')) and
        all(receipt[k] is False for k in ('runtime_qualified','guest_credit_transferred','validator_functions_replaced',
            'historical_receipts_rewritten','consumer_artifact_manifest_modified')), 'Original main process receipt differs')
    require(report['schema']==('heptakernel.disk-init-elf-layout-host.v1' if kind=='layout' else 'heptakernel.disk-init-start-stack-host.v2') and
        report['runtime_report']==baseline and report['runtime_qualified'] is False and report['full_linux_acceptance']=='HOLD' and
        report['native_graph']==selected['graphs'][kind]['graph']['linked'] and report['loaded_native_text_unchanged'] is True,
        'Original host qualification scope differs')
    sources=report['source_inputs']
    require(type(sources) is dict and script in sources and all(name in selected['source_roles'] and
        receipt==selected['source_roles'][name] for name,receipt in sources.items()), 'Unfrozen original-main source dependency')
    require({str(p.relative_to(directory/'inputs')) for p in (directory/'inputs').rglob('*') if p.is_file()}==set(sources),
        'Original source snapshot inventory differs')
    for name,receipt in sources.items():require((directory/'inputs'/name).read_bytes()==read(receipt),'Original source snapshot changed')
    replay=trace.readback(kind,observer,report,directory)
    if kind=='layout':
        require(report['actual_guest_executions']==0 and type(report['actual_guest_executions']) is int and
            report['refusal_calls']==18 and type(report['refusal_calls']) is int and
            report['complete_elf_validator'] is False and report['caller_complete_elf_admission_required'] is True and
            report['complete_roots_and_canaries_compared'] is True and report['native_layout']==selected['graphs'][kind]['owner'],
            'ELF layout original scope differs')
        controls=[]
        summary={k:report[k] for k in ('status','native_calls','accepted_calls','refusal_calls','complete_root_bytes_compared')}
    else:
        require(report['actual_cpl3_entries']==0 and type(report['actual_cpl3_entries']) is int and
            all(type(report[k]) is int for k in ('value_refusals','shape_refusals','compiled_controls','initialized_page_bytes','zeroed_prefix_bytes')) and
            (report['value_refusals'],report['shape_refusals'],report['compiled_controls'],report['initialized_page_bytes'],report['zeroed_prefix_bytes'])==(23,11,6,4096,3904) and
            report['native_init_stack']==selected['graphs'][kind]['owner'] and
            all(report[k] is True for k in ('complete_request_page_receipt_and_canaries_compared','initialization_after_admission',
                'refused_dirty_page_and_receipt_unchanged','original_admission_and_legacy_layout_retained','all_inputs_reread',
                'legacy_vector_model_compared')), 'Initial stack original scope differs')
        controls=control_readback(observer,report,directory,selected)
        summary={k:report[k] for k in ('status','native_calls','accepted_calls','value_refusals','shape_refusals','compiled_controls','complete_root_bytes_compared')}
    return dict(target=target,original_report=identity(report_path),original_selection=identity(selection_path),
        payload_semantic_replay=replay,compiled_control_hash_readback=controls,original_terminal_summary=summary,
        original_main_native_calls=report['native_calls']+len(controls),actual_hia_compiler_executions=2*len(controls),
        ordinary_linker_executions=len(controls),original_live_canary_checks_preserved=True,
        saved_canary_bytes=0,guest_executions=0,complete_artifacts=native.census(directory))
