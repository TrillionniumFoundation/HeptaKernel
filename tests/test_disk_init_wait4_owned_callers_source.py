#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Source/admission regressions only: no compiled HIA calls or guests."""
from __future__ import annotations
import ast, copy, ctypes as C, importlib, json, subprocess, sys, tempfile, unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_wait4_owned_caller_support as support
import run_disk_init_wait4_owned_callers as runner

class Source(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.modules={family:importlib.import_module(support.module_name(family)) for family in support.FAMILIES}

    def test_seven_source_pins_and_explicit_reversible_changes(self):
        for family,module in self.modules.items():
            with self.subTest(family=family):
                raw=Path(module.__file__).read_bytes()
                self.assertEqual((support.sha(raw),len(raw)),support.FAMILIES[family][:2])
                code,receipt=support.derive(ROOT,family)
                self.assertEqual(code.count('library.'+support.EXPORT),1)
                self.assertNotIn('library.'+support.OLD_EXPORT,code)
                self.assertNotIn('.ROOT=',code)
                self.assertEqual(set(n.name for n in ast.parse(code).body),
                                 {'main','link'} if family=='ioctl-cloexec' else {'main'})
                self.assertTrue(receipt['exact_reverse_substitution'])
                self.assertFalse(receipt['original_module_globals_modified'])
                self.assertIn('cases',receipt['unchanged_functions'])

    def test_original_case_counts_without_execution(self):
        for family,module in self.modules.items():
            with self.subTest(family=family):
                cases=list(module.cases())
                if family=='ioctl-cloexec':
                    controlled=list(module.controlled_cases())
                    self.assertEqual((len(cases),sum(len(c['commands']) for c in cases)),(334,546))
                    self.assertEqual((len(controlled),sum(len(c['commands']) for c in controlled)),(26,26))
                else:
                    self.assertEqual(len(cases),support.FAMILIES[family][2])
        self.assertEqual(sum(r[2] for r in support.FAMILIES.values()),3359)
        self.assertEqual(sum(r[3] for r in support.FAMILIES.values()),3571)

    def test_copied_namespaces_leave_originals_unchanged(self):
        ledger=SimpleNamespace(observe_case=lambda function:function)
        for family,module in self.modules.items():
            with self.subTest(family=family):
                code,_=support.derive(ROOT,family)
                before={name:id(value) for name,value in vars(module).items()}
                native,contract=object(),object()
                namespace=support.derived_namespace(module,code,'derived.py',native,contract,ledger)
                self.assertIs(namespace['cases'],module.cases)
                self.assertIs(namespace['main'].__globals__['native'],native)
                self.assertIs(namespace['main'].__globals__['contract'],contract)
                self.assertIs(namespace['ROOT'],module.ROOT)
                self.assertEqual(before,{name:id(value) for name,value in vars(module).items()})
                if hasattr(module,'common'):
                    self.assertIs(namespace['common'].original,module.common)
                    self.assertIs(namespace['common'].run_case,module.common.run_case)

    def test_extra_oracle_manifest_exact(self):
        raw=support.PIN_FILE.read_bytes()
        self.assertEqual(support.sha(raw),support.PIN_SHA256)
        pins=json.loads(raw)
        self.assertEqual(pins['source_count'],53)
        self.assertEqual(len(pins['files']),53)
        for name,row in pins['files'].items():
            data=(ROOT/name).read_bytes()
            self.assertEqual(dict(bytes=len(data),sha256=support.sha(data)),row,name)

    def test_original_linux_reference_locked_sources_verify_at_natural_root(self):
        original=self.modules['ioctl-cloexec'].linux_reference.pinned
        self.assertEqual(original.LOCKED,ROOT/'tests/linux_reference/fionread_locked')
        identity=original.verify_sources()
        self.assertEqual(identity['commit'],'7595a62d45ee1a2297eafa5f2ef5d0a45142d84d')
        self.assertEqual(len(identity['files']),3)
        pins=json.loads(support.PIN_FILE.read_bytes())
        locked={name:row for name,row in pins['files'].items()
                if name.startswith('tests/linux_reference/fionread_locked/')}
        self.assertEqual(len(locked),12)
        self.assertEqual(sum(row['bytes'] for row in locked.values()),218153)

    def test_modified_family_source_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);(base/'tests').mkdir()
            family='owned-open';name=support.module_name(family)+'.py'
            raw=(ROOT/'tests'/name).read_bytes()
            (base/'tests'/name).write_bytes(raw.replace(b'for nr in (2,257)',b'for nr in (2,)'))
            with self.assertRaisesRegex(ValueError,'Retained family source changed'):
                support.derive(base,family)

    def test_worker_uses_typed_selection_not_old_native_report(self):
        selection={'original_providers_report':{'path':'providers.json'},
                   'original_fionread_report':{'path':'fionread.json'},
                   'original_cloexec_report':{'path':'cloexec.json'}}
        for family in support.FAMILIES:
            args=runner.worker_arguments(family,selection,Path('typed.json'),Path('linux.json'),Path('out'))
            self.assertEqual(args[:2],['--native-report','typed.json'])
        args=runner.worker_arguments('ioctl-cloexec',selection,Path('typed.json'),Path('linux.json'),Path('out'))
        self.assertIn('--owner-report',args)
        self.assertIn('--fionread-report',args)
        self.assertIn('--linux-reference-report',args)

def synthetic_image(base):
    """Structurally typed JSON fixtures, deliberately not ELF/execution proof."""
    paths=[]
    for index in range(102):
        path=base/('object-'+str(index)+'.o');path.write_bytes(('synthetic-object-'+str(index)).encode());paths.append(str(path))
    rows=[support.identity(path) for path in paths]
    def save(name,value):
        path=base/name;support.write_json(path,value);return support.identity(path)
    unused=save('unused.json',{})
    owners=dict(fionread_report=unused,cloexec_report=unused)
    caller=dict(native=dict(path=paths[75]))
    native=dict(object_paths=paths[:101],object_sha256=[r['sha256'] for r in rows[:101]],
                exports={'bridge':support.OLD_EXPORT},usercopy_frame=caller,usercopy_providers=owners,
                usercopy_frame_report=save('old-caller.json',caller),usercopy_providers_report=save('owners.json',owners),
                shared_usercopy_providers=[],selected_usercopy_ordinary_providers=[])
    original=save('original.json',dict(native=native))
    candidate=save('candidate.json',dict(schema=support.CANDIDATE_SCHEMA,status='COMPILED',compile=dict(object=rows[101])))
    providers={'provider-'+str(i):dict(path=paths[i],object_sha256=rows[i]['sha256'],index=i) for i in range(19)}
    image=dict(schema=support.IMAGE_SCHEMA,status='LINKED',linked_object_count=102,preserved_object_count=101,
               appended_object_count=1,candidate_import_count=19,candidate_external_call_sites=35,full_linux_acceptance='HOLD',
               native_calls=0,guest_executions=0,actual_privileged_calls=0,compiler_invocations=0,
               inputs=dict(original=original,candidate=candidate),
               inventory=dict(object_paths=paths,object_sha256=[r['sha256'] for r in rows]),
               provider_binding=dict(candidate=rows[101],original_caller=rows[75],providers=providers,
                   all_exports={name:dict(path=paths[index],object_sha256=rows[index]['sha256'],index=index)
                                for name,index in ((support.EXPORT,101),(support.OLD_EXPORT,75))}),
               baseline_repository=str(base),candidate_repository=str(base))
    for name in ('runtime_qualified','guest_qualified','default_runtime_integrated','unified_mixed_profile_gate_claimed','mixed_profile_prelink_claimed'):
        image[name]=False
    return base/'image.json',image


class Admission(unittest.TestCase):
    def test_structural_selection_does_not_claim_execution(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory));support.write_json(path,image)
            result=support.select(path,'owned-path')
            self.assertEqual(result['selected_index'],101)
            self.assertEqual(result['selected_export'],support.EXPORT)
            self.assertEqual(result['schema'],support.SELECTION_SCHEMA)
            self.assertFalse(result['runtime_qualified'])
            self.assertFalse(result['full_graph_executed'])
            self.assertEqual(result['guest_executions'],0)

    def test_wrong_domains_counts_and_claims_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory))
            changes=[('schema','heptakernel.disk-init-runtime.v1'),('status','BUILDING'),
                     ('linked_object_count',101),('linked_object_count',102.0),('candidate_import_count',True),
                     ('native_calls',0.0),('runtime_qualified',1),('full_linux_acceptance','PASS')]
            for field,value in changes:
                with self.subTest(field=field,value=value):
                    changed=copy.deepcopy(image);changed[field]=value;support.write_json(path,changed)
                    with self.assertRaises(ValueError):support.select(path,'owned-path')

    def test_wrong_actual_export_slot_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory))
            image['provider_binding']['all_exports'][support.EXPORT]['index']=100
            support.write_json(path,image)
            with self.assertRaisesRegex(ValueError,'Export ownership'):support.select(path,'owned-path')

    def test_candidate_cannot_become_an_import_provider(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory))
            image['provider_binding']['providers']['provider-0']['index']=101
            support.write_json(path,image)
            with self.assertRaisesRegex(ValueError,'not an original provider'):support.select(path,'owned-path')

    def test_changed_candidate_bytes_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory));support.write_json(path,image)
            Path(image['inventory']['object_paths'][101]).write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'Object inventory changed'):support.select(path,'owned-path')

    def test_duplicate_inventory_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            path,image=synthetic_image(Path(directory))
            image['inventory']['object_paths'][101]=image['inventory']['object_paths'][100]
            support.write_json(path,image)
            with self.assertRaisesRegex(ValueError,'102-object'):support.select(path,'owned-path')

    def test_original_native_schema_rejected_at_authority(self):
        original=SimpleNamespace(IMPORTS={},sha=support.sha,identity=support.identity,
                                 write_json=support.write_json,source_paths=lambda:[])
        authority=support.NativeSelection({},original,Path('.'))
        with self.assertRaisesRegex(ValueError,'Old native report rejected'):
            authority.verify(dict(schema='heptakernel.disk-init-usercopy-frame-native-build.v1'))

    def test_shared_provider_complete_byte_mapping(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);graph=base/'graph.o';linked=base/'duplicate.o'
            graph.write_bytes(b'full-original-object');linked.write_bytes(graph.read_bytes())
            row=support.identity(graph)
            mapping=dict(provider_path=str(linked),retained_path=str(graph),object_sha256=row['sha256'],
                         exports=['one'],complete_object_bytes_identical=True)
            old=dict(shared_usercopy_providers=[mapping],selected_usercopy_ordinary_providers=[str(graph)])
            result=support.bind_provider_paths([str(linked)],old,[row])
            self.assertEqual(result[0]['index'],0)
            self.assertEqual(result[0]['linked_identity']['path'],str(linked))
            self.assertEqual(result[0]['graph_identity']['path'],str(graph))
            old['shared_usercopy_providers']=[]
            with self.assertRaisesRegex(ValueError,'lacks original retained mapping'):
                support.bind_provider_paths([str(linked)],old,[row])

    def test_shared_provider_ambiguous_or_changed_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);first=base/'first.o';second=base/'second.o'
            first.write_bytes(b'original');second.write_bytes(first.read_bytes())
            old=dict(shared_usercopy_providers=[],selected_usercopy_ordinary_providers=[str(first),str(second)])
            with self.assertRaisesRegex(ValueError,'exactly one'):
                support.bind_provider_paths([str(first)],old,[support.identity(first),support.identity(second)])
            first.write_bytes(b'changed')
            with self.assertRaisesRegex(ValueError,'exactly one'):
                support.bind_provider_paths([str(first)],old,[support.identity(second)])

    def test_boolean_and_float_receipt_counts_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            p=Path(directory)/'one';p.write_bytes(b'x')
            for value in (True,1.0):
                row=support.identity(p);row['bytes']=value
                with self.assertRaisesRegex(ValueError,'byte count'):support.read_receipt(row)

    def test_wrong_main_ledger_and_linux_reference_counts_refused(self):
        family='ioctl-cloexec'
        result=dict(schema=support.derived_schema(family),status='PASS',native_caller_calls=734,
                    complete_loaded_text_unchanged=True,runtime_qualified=False,full_linux_acceptance='HOLD',
                    actual_privileged_calls=0,reference_scope=dict(matched_fixtures=162,matched_calls=162,omitted_fixtures=60))
        ledger=dict(attempted_native_invocations=734,completed_new_export_calls=734,verified_new_export_calls=734,
                    completed_scenarios=522,partial_call_count_unknown=False)
        runner.validate_family_result(family,result,ledger)
        for field in ('attempted_native_invocations','completed_new_export_calls','verified_new_export_calls'):
            bad=dict(ledger);bad[field]=733
            with self.assertRaises(ValueError):runner.validate_family_result(family,result,bad)
        result['reference_scope']['matched_calls']=161
        with self.assertRaisesRegex(ValueError,'reference calls reduced'):runner.validate_family_result(family,result,ledger)


class Accounting(unittest.TestCase):
    def test_python_stub_attempt_return_and_verified_are_distinct(self):
        # This test calls a Python stub, never ctypes/HIA or a guest.
        with tempfile.TemporaryDirectory() as directory:
            ledger=support.InvocationLedger(Path(directory)/'ledger.jsonl')
            fn=mock.Mock(return_value=0)
            fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint32
            def original(case,function):
                status=function(1,160,2,4096,3,122880)
                self.assertEqual(status,0);return dict(status='PASS')
            try:
                with mock.patch.object(support.C,'cast',return_value=SimpleNamespace(value=1234)):
                    ledger.observe_case(original)({},fn)
                self.assertEqual(ledger.summary(),dict(attempted_native_invocations=1,completed_new_export_calls=1,
                    verified_new_export_calls=1,completed_scenarios=1,partial_call_count_unknown=False))
            finally:ledger.close()
            rows=[json.loads(line) for line in ledger.path.read_text().splitlines()]
            self.assertEqual([r['kind'] for r in rows],['attempt','return','verified-scenario'])
            self.assertEqual(rows[0]['export'],support.EXPORT)

    def test_python_stub_failure_preserves_unknown_partial(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger=support.InvocationLedger(Path(directory)/'ledger.jsonl')
            fn=mock.Mock(side_effect=RuntimeError('stub-failed'))
            fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint32
            try:
                with mock.patch.object(support.C,'cast',return_value=SimpleNamespace(value=1234)):
                    with self.assertRaisesRegex(RuntimeError,'stub-failed'):ledger.wrap(fn)(1,160,2,4096,3,122880)
                self.assertEqual((ledger.attempted,ledger.returned,ledger.verified),(1,0,0))
                self.assertTrue(ledger.summary()['partial_call_count_unknown'])
            finally:ledger.close()

    def test_original_oracle_failure_does_not_credit_return_as_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger=support.InvocationLedger(Path(directory)/'ledger.jsonl')
            fn=mock.Mock(return_value=0);fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint32
            def original(case,function):
                function(1,160,2,4096,3,122880);raise AssertionError('original-oracle')
            try:
                with mock.patch.object(support.C,'cast',return_value=SimpleNamespace(value=1234)):
                    with self.assertRaisesRegex(AssertionError,'original-oracle'):ledger.observe_case(original)({},fn)
                self.assertEqual((ledger.attempted,ledger.returned,ledger.verified),(1,1,0))
            finally:ledger.close()

    def test_wrong_word_count_never_calls_python_stub(self):
        with tempfile.TemporaryDirectory() as directory:
            ledger=support.InvocationLedger(Path(directory)/'ledger.jsonl');fn=mock.Mock()
            try:
                with self.assertRaisesRegex(ValueError,'six-word ABI'):ledger.wrap(fn)(1,160,2,4096,3)
                fn.assert_not_called();self.assertEqual(ledger.attempted,0)
            finally:ledger.close()

    def test_original_tool_raw_streams_retained_without_running_compiler(self):
        with tempfile.TemporaryDirectory() as directory:
            recorder=support.ProcessRecorder(Path(directory)/'commands')
            result=subprocess.CompletedProcess(['cc'],0,b'original stdout\n',b'original stderr\n')
            with mock.patch.object(support.subprocess,'run',return_value=result) as run:
                self.assertIs(recorder.run(['cc','-c','fixture.c'],capture_output=True,timeout=60),result)
                run.assert_called_once_with(['cc','-c','fixture.c'],capture_output=True,timeout=60)
            recorder.verify()
            self.assertEqual(support.read_receipt(recorder.records[0]['stdout']),b'original stdout\n')
            self.assertEqual(support.read_receipt(recorder.records[0]['stderr']),b'original stderr\n')

    def test_tool_timeout_raw_partial_output_retained(self):
        with tempfile.TemporaryDirectory() as directory:
            recorder=support.ProcessRecorder(Path(directory)/'commands')
            error=subprocess.TimeoutExpired(['cc'],60,output=b'partial',stderr=b'error')
            with mock.patch.object(support.subprocess,'run',side_effect=error):
                with self.assertRaises(subprocess.TimeoutExpired):
                    recorder.run(['cc'],capture_output=True,timeout=60)
            row=recorder.records[0]
            self.assertEqual(row['status'],'FAIL');self.assertTrue(row['timed_out'])
            self.assertEqual(support.read_receipt(row['stdout']),b'partial')
            self.assertEqual(support.read_receipt(row['stderr']),b'error')

    def test_invalid101_campaign_is_refused_before_output_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);inputs=base/'inputs';inputs.mkdir()
            image=inputs/'image.json';support.write_json(image,dict(schema='old101',status='BUILT'))
            reference=inputs/'reference.json';reference.write_text('{}\n')
            out=base/'attempt'
            args=SimpleNamespace(runtime_report=image,linux_reference_report=reference,output=out)
            with mock.patch.object(support,'verify_image') as verifier:
                with self.assertRaisesRegex(ValueError,'Wrong input domain'):runner.campaign(args)
                verifier.assert_not_called()
            self.assertFalse(out.exists())

    def test_output_inside_frozen_image_evidence_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);image=base/'report.json';image.write_text('{}\n')
            before=image.read_bytes();out=base/'new-child'
            args=SimpleNamespace(runtime_report=image,output=out)
            with self.assertRaisesRegex(ValueError,'frozen image evidence'):runner.campaign(args)
            self.assertFalse(out.exists());self.assertEqual(image.read_bytes(),before)


class RequiredBoundaries(unittest.TestCase):
    def test_all_original_bad_lengths_reach_the_python_protocol_stub(self):
        vectors=[(0,4096,122880),(159,4096,122880),(161,4096,122880),
                 (160,0,122880),(160,4095,122880),(160,4097,122880),
                 (160,4096,0),(160,4096,122879),(160,4096,122881)]
        with tempfile.TemporaryDirectory() as directory:
            ledger=support.InvocationLedger(Path(directory)/'lengths.jsonl')
            fn=mock.Mock(return_value=1);fn.argtypes=[C.c_void_p,C.c_size_t]*3;fn.restype=C.c_uint32
            def original(lengths,function):
                self.assertEqual(function(1,lengths[0],2,lengths[1],3,lengths[2]),1)
                return dict(status='PASS')
            try:
                with mock.patch.object(support.C,'cast',return_value=SimpleNamespace(value=1234)):
                    for lengths in vectors:ledger.observe_case(original)(lengths,fn)
                self.assertEqual((ledger.attempted,ledger.returned,ledger.verified,ledger.scenarios),(9,9,9,9))
                self.assertEqual(fn.call_count,9)
            finally:ledger.close()
            attempts=[r for r in map(json.loads,ledger.path.read_text().splitlines()) if r['kind']=='attempt']
            self.assertEqual([r['root_lengths'] for r in attempts],list(map(list,vectors)))

    def test_self_reported_foreign_validator_cannot_launch(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);producer=base/'foreign';(producer/'tools').mkdir(parents=True)
            (producer/'tests').mkdir()
            image_validator=producer/'tools/build_disk_init_wait4_nochild_runtime.py'
            image_validator.write_text("print('self-reported READBACK_PASS')\n")
            candidate_validator=producer/'tests/disk_init_wait4_nochild_frame_build_support.py'
            candidate_validator.write_text("print('self-reported COMPILED')\n")
            candidate=base/'candidate.json';support.write_json(candidate,dict(source_inputs={}))
            image=base/'image.json'
            support.write_json(image,dict(schema=support.IMAGE_SCHEMA,candidate_repository=str(producer),
                validator=support.identity(image_validator),inputs=dict(candidate=support.identity(candidate))))
            with mock.patch.object(support,'run_command') as execute:
                with self.assertRaisesRegex(ValueError,'Producer entry differs'):
                    support.verify_image(image,base/'logs','before')
                execute.assert_not_called()

    def test_canonical_reader_rejects_arbitrary_function_and_changed_input(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);original=base/'original.json';support.write_json(original,dict(schema='original',status='COMPILED'))
            selection=dict(original_native_report=support.identity(original))
            reader=support.CanonicalReader(selection,base/'observer',base/'logs')
            with mock.patch.object(support,'run_command') as execute:
                with self.assertRaisesRegex(ValueError,'Unknown canonical validator'):
                    reader.verify('unlisted_script',{})
                with self.assertRaisesRegex(ValueError,'input was changed'):
                    reader.verify('native',dict(schema='new-schema',status='COMPILED'))
                execute.assert_not_called()



class SourceDomainProtocol(unittest.TestCase):
    def test_fresh_imports_keep_natural_roots_and_ignore_shadow_and_cache(self):
        import os,py_compile
        base_name='_hepta_wait4_boundary_base';observer_name='_hepta_wait4_boundary_observer'
        base_text="from pathlib import Path\nROOT=Path(__file__).resolve().parents[1]\nMARKER='from-source'\n"
        bad_text=base_text.replace('from-source','from-cache!')
        self.assertEqual(len(base_text),len(bad_text))
        observer_text="from pathlib import Path\nimport "+base_name+" as base\nROOT=Path(__file__).resolve().parents[1]\n"
        def row(raw):
            data=raw.encode();return dict(bytes=len(data),sha256=support.sha(data))
        retained={'tools/'+base_name+'.py':row(base_text)}
        extra={'tests/'+observer_name+'.py':row(observer_text)}
        adapters={}
        for index,module in enumerate(tuple(sys.modules.values())):
            source=getattr(module,'__file__',None)
            if source and Path(source).resolve().is_relative_to(ROOT) and Path(source).is_file():
                adapters['preexisting/'+str(index)+'/'+Path(source).name]=support.identity(source)
        unique={r['path']:(name,r) for name,r in adapters.items()};adapters=dict(unique.values())
        for observer_only in (False,True):
            with self.subTest(observer_only=observer_only),tempfile.TemporaryDirectory() as directory:
                root=Path(directory);baseline=root/'baseline';observer=root/'observer'
                for target in (baseline/'tools',observer/'tools',observer/'tests'):target.mkdir(parents=True)
                (baseline/'tools'/(base_name+'.py')).write_text(base_text)
                shadow=observer/'tools'/(base_name+'.py');shadow.write_text(bad_text)
                timestamp=shadow.stat().st_mtime_ns
                py_compile.compile(str(shadow),doraise=True)
                shadow.write_text(base_text);os.utime(shadow,ns=(timestamp,timestamp))
                (observer/'tests'/(observer_name+'.py')).write_text(observer_text)
                old_path=list(sys.path);domains=None
                try:
                    with mock.patch.object(support,'pin_sets',return_value=(retained,extra)):
                        domains=support.SourceDomains(baseline,observer,adapters,observer_only=observer_only)
                        domains.install()
                        sys.path[:0]=[str(observer/'tools'),str(observer/'tests'),str(baseline/'tools')]
                        base_module=importlib.import_module(base_name)
                        observer_module=importlib.import_module(observer_name)
                        selected=observer if observer_only else baseline
                        self.assertEqual(base_module.ROOT,selected)
                        self.assertEqual(observer_module.ROOT,observer)
                        self.assertIs(observer_module.base,base_module)
                        self.assertEqual(base_module.MARKER,'from-source')
                        origins=domains.loaded_sources([base_module,observer_module])
                        self.assertTrue(origins[base_name]['domain_source'].startswith(
                            'observer/' if observer_only else 'baseline/'))
                        for source in (baseline/'tools'/(base_name+'.py'),shadow):
                            key=domains.name(source);self.assertEqual(domains.path(key),source)
                        domains.verify()
                finally:
                    if domains is not None:domains.uninstall()
                    sys.path[:]=old_path
                    sys.modules.pop(base_name,None);sys.modules.pop(observer_name,None)



class OutputAdmission(unittest.TestCase):
    def fixture(self,base):
        source={name:base/'sources'/name for name in ('baseline','candidate','observer','adapter')}
        source.update({name:base/'declared'/name for name in ('image-output','original-output','candidate-output','reference-output')})
        paths={name:base/'evidence'/name/'report.json' for name in ('image','original','candidate','reference','selection')}
        paths.update({name:base/'external'/name/'artifact.bin' for name in ('linked','image-artifact','observer-object','linker','compiler')})
        reference_fields=('reference_kernel','reference_configuration','reference_build_report','init','inputs','controls','initramfs')
        paths.update({name:base/'external'/name/'reference.bin' for name in
            (*reference_fields,'reference-source','reference-snapshot','reference-tool','reference-observation')})
        for path in paths.values():
            path.parent.mkdir(parents=True,exist_ok=True);path.write_text('{}\n')
        support.write_json(paths['reference'],{'output':str(source['reference-output']),
            'source_inputs':{str(paths['reference-source']):{**support.identity(paths['reference-source']),
                'snapshot':support.identity(paths['reference-snapshot'])}},
            'tools':{'cc':support.identity(paths['reference-tool'])},
            'campaigns':{'host':{'observation':support.identity(paths['reference-observation'])}},
            **{name:support.identity(paths[name]) for name in reference_fields}})
        for name in ('original','candidate'):
            support.write_json(paths[name],{'output':str(source[name+'-output']),
                'compilers':{'core':support.identity(paths['compiler'])},
                'graph':{'object_paths':[str(paths['linked'])]}})
        image=dict(schema=support.IMAGE_SCHEMA,baseline_repository=str(source['baseline']),
                   candidate_repository=str(source['candidate']),output=str(source['image-output']),
                   artifacts={name:support.identity(paths[name]) for name in ('linked','image-artifact','observer-object','linker')},
                   inputs={name:support.identity(paths[name]) for name in ('original','candidate')})
        support.write_json(paths['image'],image)
        support.write_json(paths['selection'],{'image_report':{'path':str(paths['image'])}})
        args=SimpleNamespace(runtime_report=paths['image'],selection_report=paths['selection'],
            baseline_repository=source['baseline'],observer_repository=source['observer'],
            linux_reference_report=paths['reference'],input_report=paths['original'],
            worker_family='owned-open',canonical_kind='native',output=base/'result')
        return source,paths,args

    def snapshot(self,base):
        return {str(p.relative_to(base)):p.read_bytes() for p in base.rglob('*') if p.is_file()}

    def test_output_disjointness_resolves_alias_and_both_directions_without_writes(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source=base/'source';source.mkdir()
            alias=base/'alias';alias.symlink_to(source,target_is_directory=True)
            before=self.snapshot(base)
            for out in (source,source/'new',base,alias/'new'):
                with self.subTest(out=str(out)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                    runner.execution_output(out,{'original source':source})
            out=base/'independent';self.assertEqual(runner.execution_output(out,{'source':source}),out)
            self.assertFalse(out.exists());self.assertEqual(self.snapshot(base),before)

    def test_campaign_rejects_all_source_and_evidence_overlaps_before_mkdir(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            protected=list(source.values())+[path.parent for name,path in paths.items() if name!='selection']
            with mock.patch.object(runner,'ROOT',source['adapter']),mock.patch.object(support,'verify_image') as verify:
                for protected_root in protected:
                    for out in (protected_root,protected_root/'new',protected_root.parent):
                        args.output=out
                        with self.subTest(out=str(out)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            runner.campaign(args)
                        self.assertEqual(self.snapshot(base),before)
                verify.assert_not_called()

    def test_worker_rejects_all_source_and_evidence_overlaps_before_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            protected=list(source.values())+[p.parent for p in paths.values()]
            with mock.patch.object(runner,'ROOT',source['adapter']),mock.patch.object(support,'select') as select:
                for protected_root in protected:
                    for out in (protected_root,protected_root/'new',protected_root.parent):
                        args.output=out
                        with self.subTest(out=str(out)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            runner.worker(args)
                        self.assertEqual(self.snapshot(base),before)
                select.assert_not_called()

    def test_canonical_worker_rejects_both_source_and_input_containment_before_mkdir(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            protected=[source[n] for n in ('baseline','observer','adapter','original-output')]+[
                paths[n].parent for n in ('original','compiler','linked')]
            with mock.patch.object(runner,'ROOT',source['adapter']),mock.patch.object(support,'SourceDomains') as domains:
                for protected_root in protected:
                    for out in (protected_root,protected_root/'new',protected_root.parent):
                        args.output=out
                        with self.subTest(out=str(out)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            runner.canonical_worker(args)
                        self.assertEqual(self.snapshot(base),before)
                domains.assert_not_called()

    def test_campaign_cannot_create_observer_in_source_or_frozen_evidence_tree(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            protected=[source[n] for n in ('baseline','candidate','adapter','image-output','original-output','candidate-output','reference-output')]+[
                path.parent for name,path in paths.items() if name!='selection']
            with mock.patch.object(runner,'ROOT',source['adapter']),mock.patch.object(support,'verify_image') as verify:
                for protected_root in protected:
                    for observer in (protected_root,protected_root/'new',protected_root.parent):
                        args.observer_repository=observer
                        with self.subTest(observer=str(observer)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            runner.campaign(args)
                        self.assertFalse(args.output.exists());self.assertEqual(self.snapshot(base),before)
                verify.assert_not_called()


    def test_observer_preparation_refuses_every_source_overlap_before_first_write(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            baseline,adapter,observer=source['baseline'],source['adapter'],source['observer']
            with mock.patch.object(support,'ROOT',adapter),mock.patch.object(support,'pin_sets') as pins:
                for protected_root in (baseline,adapter):
                    for destination in (protected_root,protected_root/'new',protected_root.parent):
                        with self.subTest(observer=str(destination)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            support.prepare_observer_repository(destination,baseline,base/'receipts/observer.json')
                        self.assertEqual(self.snapshot(base),before)
                for protected_root in (baseline,adapter,observer):
                    for receipt in (protected_root,protected_root/'receipt.json',protected_root.parent):
                        with self.subTest(receipt=str(receipt)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            support.prepare_observer_repository(observer,baseline,receipt)
                        self.assertFalse(observer.exists());self.assertEqual(self.snapshot(base),before)
                pins.assert_not_called()

    def test_observer_receipt_symlink_is_refused_and_independent_mirror_creation_succeeds(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);baseline=base/'baseline';baseline.mkdir()
            adapter=base/'adapter';adapter.mkdir();observer=base/'observer'
            raw=b'exact original source\n';(baseline/'original.py').write_bytes(raw)
            retained={'original.py':{'bytes':len(raw),'sha256':support.sha(raw)}}
            alias=base/'receipt.json';alias.symlink_to(baseline/'original.py')
            with mock.patch.object(support,'ROOT',adapter),mock.patch.object(support,'pin_sets',return_value=(retained,{})):
                with self.assertRaisesRegex(ValueError,'Output overlaps'):
                    support.prepare_observer_repository(observer,baseline,alias)
                self.assertFalse(observer.exists());self.assertEqual((baseline/'original.py').read_bytes(),raw)
                (base/'temporary.json.new').symlink_to(baseline/'original.py')
                with self.assertRaisesRegex(ValueError,'Output overlaps'):
                    support.prepare_observer_repository(observer,baseline,base/'temporary.json')
                self.assertFalse(observer.exists());self.assertEqual((baseline/'original.py').read_bytes(),raw)
                report=support.prepare_observer_repository(observer,baseline,base/'receipts/report.json')
                self.assertEqual(report['status'],'SOURCE_PASS')
                self.assertEqual(report['baseline_writes'],0)
                self.assertEqual((observer/'original.py').read_bytes(),raw)
                self.assertEqual((baseline/'original.py').read_bytes(),raw)


    def test_copied_receipts_bind_declared_outputs_external_artifacts_and_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base)
            image=support.document(paths['image'])
            protected=runner.image_inputs(paths['image'],image)
            expected={source[n] for n in ('baseline','candidate','image-output','original-output','candidate-output')}
            expected.update(paths[n].parent for n in ('image','original','candidate','linked','image-artifact','observer-object','linker','compiler'))
            self.assertTrue(expected.issubset(set(protected.values())))
            raw=paths['original'].read_bytes();paths['original'].write_bytes(raw+b' ')
            with self.assertRaises(ValueError):runner.image_inputs(paths['image'],image)
            self.assertFalse(args.output.exists())

    def test_independent_campaign_reaches_original_verifier_after_path_admission(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base)
            with mock.patch.object(support,'verify_image',side_effect=ValueError('original verifier reached')) as verify:
                with self.assertRaisesRegex(ValueError,'original verifier reached'):
                    runner.campaign(args)
                verify.assert_called_once_with(paths['image'],args.output/'image-readbacks','before')
            report=support.document(args.output/'report.json')
            self.assertEqual(report['status'],'FAIL')
            self.assertIsNone(report['actual_native_calls'])
            self.assertEqual(report['families_attempted'],[])


    def test_copied_linux_reference_external_inputs_are_guarded_before_first_write(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            reference=runner.linux_reference_inputs(paths['reference'])
            expected={source['reference-output'],paths['reference'].parent}
            expected.update(path.parent for name,path in paths.items() if name.startswith('reference') or name in ('init','inputs','controls','initramfs'))
            self.assertTrue(expected.issubset(set(reference.values())))
            foreign=base/'absolute-source-key'/'source.c'
            collected=runner.declared_input_paths({str(foreign):{'path':str(paths['reference-source'])}},'key-protocol')
            self.assertIn(foreign.parent,collected.values())
            self.assertIn(paths['reference-source'].parent,collected.values())
            with mock.patch.object(support,'verify_image') as verify,mock.patch.object(support,'select') as select:
                for entry in (runner.campaign,runner.worker):
                    for root in expected:
                        args.output=root/'new-output'
                        with self.subTest(entry=entry.__name__,root=str(root)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                            entry(args)
                        self.assertEqual(self.snapshot(base),before)
                verify.assert_not_called();select.assert_not_called()


    def test_selected_current_host_tools_are_protected_outside_saved_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            base=Path(directory);source,paths,args=self.fixture(base);before=self.snapshot(base)
            selected={name:str(base/'current-tools'/name/'executable') for name in ('cc','ld','nm')}
            python=str(base/'current-tools/python/interpreter')
            with mock.patch.object(runner.shutil,'which',side_effect=lambda name:selected.get(name)), \
                 mock.patch.object(runner.sys,'executable',python), \
                 mock.patch.object(support,'verify_image') as verify, \
                 mock.patch.object(support,'select') as select, \
                 mock.patch.object(support,'SourceDomains') as domains:
                protected=runner.execution_tool_inputs()
                self.assertEqual(set(protected.values()),{Path(p).parent for p in [python,*selected.values()]})
                for entry in (runner.campaign,runner.worker,runner.canonical_worker):
                    for root in protected.values():
                        for output in (root,root/'new',root.parent):
                            args.output=output
                            with self.subTest(entry=entry.__name__,output=str(output)),self.assertRaisesRegex(ValueError,'Output overlaps'):
                                entry(args)
                            self.assertEqual(self.snapshot(base),before)
                verify.assert_not_called();select.assert_not_called();domains.assert_not_called()

if __name__=='__main__':
    unittest.main(verbosity=2)
