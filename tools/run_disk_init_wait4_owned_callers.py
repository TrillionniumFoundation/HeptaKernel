#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run all seven retained host suites through default102's actual index101."""
from __future__ import annotations
import argparse, gzip, importlib, json, shutil, sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_wait4_owned_caller_support as support
SCHEMA='heptakernel.disk-init-wait4-owned-callers-host.v1'
WORKER_SCHEMA='heptakernel.disk-init-wait4-owned-caller-worker.v1'
require,same,integer=support.require,support.same,support.integer
identity,document,write_json=support.identity,support.document,support.write_json

def own_sources():
    return {str(p.relative_to(ROOT)):identity(p) for p in
        (Path(__file__).resolve(),Path(support.__file__).resolve(),support.PIN_FILE)}

execution_output=support.execution_output

def declared_input_paths(report,label):
    """Protect declared artifact/tool trees even when the receipt was copied."""
    protected={}
    def walk(value,prefix):
        if isinstance(value,dict):
            for name,child in value.items():
                key=prefix+'.'+name+'#'+str(len(protected))
                if Path(name).is_absolute():
                    protected[key+'.source-key']=Path(name).resolve().parent
                if name in ('path','output','directory') and isinstance(child,str) and Path(child).is_absolute():
                    path=Path(child).resolve()
                    protected[key]=path.parent if name=='path' else path
                elif name=='object_paths' and isinstance(child,list):
                    for index,path in enumerate(child):
                        if isinstance(path,str) and Path(path).is_absolute():
                            protected[key+'['+str(index)+']']=Path(path).resolve().parent
                if isinstance(child,(dict,list)):walk(child,key)
        elif isinstance(value,list):
            for index,child in enumerate(value):walk(child,prefix+'['+str(index)+']')
    walk(report,label)
    return protected

def execution_tool_inputs():
    paths={'Python interpreter':Path(sys.executable).resolve().parent}
    for name in ('cc','ld','nm'):
        executable=shutil.which(name)
        if executable is not None:paths['selected host tool '+name]=Path(executable).resolve().parent
    return paths

def linux_reference_inputs(path):
    path=Path(path).resolve()
    return {'Linux reference evidence':path.parent,
            **declared_input_paths(document(path),'Linux reference')}

def image_inputs(image_path,image):
    protected={'frozen image evidence':Path(image_path).resolve().parent,
               'baseline repository':Path(image['baseline_repository']),
               'candidate repository':Path(image['candidate_repository']),
               'adapter repository':ROOT}
    protected.update({'frozen native evidence '+name:Path(row['path']).resolve().parent
                      for name,row in image['inputs'].items()})
    protected.update(execution_tool_inputs())
    protected.update(declared_input_paths(image,'image'))
    for name in ('original','candidate'):
        original=json.loads(support.read_receipt(image['inputs'][name]))
        protected.update(declared_input_paths(original,name))
    return protected

def worker_arguments(family,selection,selection_path,reference,output):
    args=['--native-report',str(selection_path),'--output',str(output)]
    if family in ('owned-open','owned-iovec','owned-piov','owned-piov2'):
        args+=['--providers-report',selection['original_providers_report']['path']]
    elif family=='owned-fionread':
        args+=['--owner-report',selection['original_fionread_report']['path']]
    elif family=='ioctl-cloexec':
        args+=['--owner-report',selection['original_cloexec_report']['path'],
               '--fionread-report',selection['original_fionread_report']['path'],
               '--linux-reference-report',str(reference)]
    return args

def validate_family_result(family,original,ledger):
    require(original['schema']==support.derived_schema(family) and original['status']=='PASS','Original derived main did not pass')
    expected_scenarios,expected_calls=support.FAMILIES[family][2:]
    integer(original['native_caller_calls'],expected_calls,'Original main call count differs')
    for name in ('attempted_native_invocations','completed_new_export_calls','verified_new_export_calls'):
        integer(ledger[name],expected_calls,'Actual new-export ledger differs: '+name)
    integer(ledger['completed_scenarios'],expected_scenarios,'Complete original scenarios differ')
    require(ledger['partial_call_count_unknown'] is False,'Incomplete native entry')
    require(original['complete_loaded_text_unchanged'] is True,'Original loaded-text check absent')
    require(original['runtime_qualified'] is False and original['full_linux_acceptance']=='HOLD','Original scope widened')
    integer(original['actual_privileged_calls'],0,'Original privileged scope widened')
    if family=='owned-path': integer(original['real_vfs_provider_calls'],0,'Path suite used original controlled providers')
    if family=='ioctl-cloexec':
        scope=original['reference_scope']
        integer(scope['matched_fixtures'],162,'Original Linux reference fixtures reduced')
        integer(scope['matched_calls'],162,'Original Linux reference calls reduced')
        integer(scope['omitted_fixtures'],60,'Original O_NONBLOCK fixture exclusion changed')


def worker(args):
    selection_path=args.selection_report.resolve();selection=document(selection_path)
    family=args.worker_family;image_path=Path(selection['image_report']['path']).resolve()
    image=document(image_path);observer=args.observer_repository.resolve()
    protected=image_inputs(image_path,image)
    protected.update({'observer repository':observer,'selection evidence':selection_path.parent})
    protected.update(linux_reference_inputs(args.linux_reference_report))
    out=execution_output(args.output,protected)
    same(selection,support.select(image_path,family),'Worker selection changed')
    out.mkdir(parents=True,exist_ok=False)
    report=dict(schema=WORKER_SCHEMA,status='FAIL',family=args.worker_family,full_campaign_qualified=False,
        runtime_qualified=False,actual_privileged_calls=0,guest_executions=0,full_graph_executed=False,
        full_linux_acceptance='HOLD',actual_native_calls=None,partial_call_count_unknown=True)
    write_json(out/'report.json',report)
    ledger=None;domains=None
    try:
        baseline=Path(selection['baseline_repository'])
        report['observer_repository']=str(observer)
        report['selection_report']=identity(selection_path);report['new_sources']=own_sources()
        report['linux_reference_report']=identity(args.linux_reference_report)
        domains=support.SourceDomains(baseline,observer,report['new_sources'],observer_only=True).install()
        original_native=importlib.import_module('disk_init_usercopy_frame_build_support')
        providers=importlib.import_module('disk_init_usercopy_providers_build_support')
        require(original_native.ROOT==providers.ROOT==observer,'Original observer helper ROOT differs')
        module=importlib.import_module(support.module_name(family))
        require(Path(module.__file__).resolve()==observer/'tests'/(support.module_name(family)+'.py'),
                'Family imported from wrong observer domain')
        require(module.ROOT==observer and module.native is original_native,'Original observer or native identity differs')
        original_native.source_paths();providers.source_paths()
        report['actual_imports_before']=domains.loaded_sources()
        before_globals={name:id(value) for name,value in vars(module).items()}
        code,derivation=support.derive(observer,family)
        code_path=out/'derived-main.py';code_path.write_text(code)
        report['derivation']=derivation;report['derived_main']=identity(code_path)
        reader=support.CanonicalReader(selection,observer,out/'original-readbacks')
        authority=support.NativeSelection(selection,module.native,out/'native-readbacks',reader=reader)
        bindings=support.LinkedSelection(module.contract,providers,selection)
        ledger=support.InvocationLedger(out/'actual-invocations.jsonl')
        commands=support.ProcessRecorder(out/'host-commands')
        namespace=support.derived_namespace(module,code,code_path,authority,bindings,ledger)
        namespace['subprocess']=commands
        namespace['source_domains']=domains
        namespace['providers']=support.ProviderSelection(providers,reader)
        native_out=out/'native'
        arguments=worker_arguments(family,selection,selection_path,args.linux_reference_report.resolve(),native_out)
        report['original_main_arguments']=arguments
        argv=sys.argv
        try:
            sys.argv=[str(code_path),*arguments]
            namespace['main']()
        finally:
            sys.argv=argv
        result=document(native_out/'report.json')
        validate_family_result(family,result,ledger.summary())
        require(len(authority.verifications)==2,'Both original native verification points must run')
        integer(len(bindings.bindings),2 if family=='ioctl-cloexec' else 1,'Original library count differs')
        require({name:id(value) for name,value in vars(module).items()}==before_globals,'Original module globals changed')
        require(module.ROOT==module.native.ROOT==providers.ROOT==observer,'Original observer ROOT changed')
        after_sources=domains.verify()
        for row in report['new_sources'].values():same(identity(row['path']),row,'New source changed')
        same(identity(selection_path),report['selection_report'],'Selection receipt changed')
        same(identity(args.linux_reference_report),report['linux_reference_report'],'Reference report changed')
        same(support.select(selection['image_report']['path'],family),selection,'Graph role changed')
        commands.verify()
        expected={'native':2}
        if family in ('owned-open','owned-iovec','owned-piov','owned-piov2'):expected['providers']=2
        if family=='owned-fionread':expected['fionread']=2
        if family=='ioctl-cloexec':expected.update(fionread=2,cloexec=2)
        observed={kind:sum(v['kind']==kind for v in reader.verifications) for kind in expected}
        same(observed,expected,'Original canonical verification points differ')
        integer(len(reader.verifications),sum(expected.values()),'Unexpected canonical verifier calls')
        report.update(status='FAMILY_PASS',original_main_report=identity(native_out/'report.json'),
            original_main_trace=result['trace'],new_native_verifications=authority.verifications,
            original_canonical_verifications=reader.verifications,
            linked_bindings=bindings.bindings,tool_commands=commands.records,
            tool_identities=commands.tools,actual_imports_after=after_sources,
            baseline_source_inputs=domains.baseline_inputs,observer_source_inputs=domains.observer_inputs,
            actual_native_calls=ledger.returned,partial_call_count_unknown=False,
            original_cases_and_oracles_preserved=True,original_module_globals_unchanged=True,
            all_original_root_checks_preserved=True,whole_context_expected_byte_claim=False,
            complete_loaded_text_unchanged=True,complete_retained_owner_text_bound=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        if ledger is not None:
            ledger.close();report['invocation_ledger']=identity(ledger.path)
            report['actual_invocations']=ledger.summary()
        if domains is not None:domains.uninstall()
        write_json(out/'report.json',report)
    print(json.dumps(dict(status=report['status'],family=family,actual_native_calls=report['actual_native_calls'],
                         full_campaign_qualified=False,guest_executions=0)))
    return report



def canonical_worker(args):
    """Known original validator functions; no caller-selected Python entrypoint."""
    kind=args.canonical_kind
    require(kind in support.CANONICAL_ROLES,'Unknown canonical reader role')
    baseline=args.baseline_repository.resolve();observer=args.observer_repository.resolve()
    input_path=args.input_report.resolve();out=args.output.resolve()
    raw=input_path.read_bytes();original=json.loads(raw)
    out=execution_output(out,{'baseline repository':baseline,'observer repository':observer,
                              'original evidence':input_path.parent,'adapter repository':ROOT,
                              **declared_input_paths(original,'original report'),**execution_tool_inputs()})
    out.mkdir(parents=True,exist_ok=False)
    module_name,function_name,_=support.CANONICAL_ROLES[kind]
    report=dict(schema='heptakernel.disk-init-wait4-owned-canonical-reader.v1',status='FAIL',kind=kind,
                module=module_name,function=function_name,baseline_repository=str(baseline),
                observer_repository=str(observer),new_selected_caller_calls=0,
                actual_privileged_calls=0,guest_executions=0,full_linux_acceptance='HOLD')
    write_json(out/'report.json',report);domains=None
    try:
        report['input_report']=identity(input_path);report['adapter_inputs']=own_sources()
        domains=support.SourceDomains(baseline,observer,report['adapter_inputs']).install()
        module=importlib.import_module(module_name)
        require(module.ROOT==baseline and Path(module.__file__).resolve()==baseline/'tests'/(module_name+'.py'),
                'Original canonical validator imported from another root')
        function=getattr(module,function_name);report['validator']=identity(module.__file__)
        before={name:id(value) for name,value in vars(module).items()}
        supplied=json.loads(raw);result=function(supplied)
        same(supplied,original,'Original input report was modified')
        same(result,original,'Original validator returned a different report')
        require(input_path.read_bytes()==raw,'Original report changed during verification')
        require(module.ROOT==baseline and getattr(module,function_name) is function,'Original validator binding changed')
        require(before=={name:id(value) for name,value in vars(module).items()},'Original validator module globals changed')
        same(identity(module.__file__),report['validator'],'Original validator source changed')
        report.update(status='READBACK_PASS',original_input_unchanged=True,returned_original_report=True,
                      actual_imports=domains.verify(),baseline_source_inputs=domains.baseline_inputs,
                      observer_source_inputs=domains.observer_inputs)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        if domains is not None:domains.uninstall()
        write_json(out/'report.json',report)
    print(json.dumps(dict(status=report['status'],kind=kind,input_report=report['input_report'],
                         new_selected_caller_calls=0)))
    return report

def campaign(args):
    image_path=args.runtime_report.resolve()
    out=execution_output(args.output,{'frozen image evidence':image_path.parent,'adapter repository':ROOT})
    image=document(image_path)
    require(image.get('schema')==support.IMAGE_SCHEMA,'Wrong input domain')
    observer=args.observer_repository.resolve()
    protected=image_inputs(image_path,image)
    protected.update(linux_reference_inputs(args.linux_reference_report))
    execution_output(observer,protected)
    out=execution_output(out,{**protected,'observer repository':observer})
    out.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',output=str(out),families={},families_attempted=[],
        full_campaign_qualified=False,runtime_qualified=False,default_runtime_integrated=False,
        full_graph_executed=False,actual_privileged_calls=0,guest_executions=0,
        original_runtime101_execution_credit_transferred=False,full_linux_acceptance='HOLD',
        actual_native_calls=None,partial_call_count_unknown=True)
    write_json(out/'report.json',report)
    try:
        report['runtime_report']=identity(image_path)
        report['linux_reference_report']=identity(args.linux_reference_report)
        report['new_sources']=own_sources()
        report['image_before']=support.verify_image(image_path,out/'image-readbacks','before')
        selections={name:support.select(image_path,name) for name in support.FAMILIES}
        baseline=Path(next(iter(selections.values()))['baseline_repository'])
        report['observer_sources']=support.prepare_observer_repository(observer,baseline,out/'observer-source-receipt.json')
        report['observer_repository']=str(observer)
        for family,selection in selections.items():
            selection_dir=out/'selections';selection_dir.mkdir(exist_ok=True)
            selection_path=selection_dir/(family+'.json');write_json(selection_path,selection)
            worker_out=out/'families'/family
            command=[Path(sys.executable).resolve(),'-I','-S','-B',Path(__file__).resolve(),
                     '--worker-family',family,'--selection-report',selection_path,
                     '--observer-repository',observer,
                     '--linux-reference-report',args.linux_reference_report.resolve(),'--output',worker_out]
            report['families_attempted'].append(family);write_json(out/'report.json',report)
            execution=support.run_command(command,out/'worker-processes',family,timeout=14400)
            worker_report=document(worker_out/'report.json')
            require(worker_report['schema']==WORKER_SCHEMA and worker_report['status']=='FAMILY_PASS','Family worker failed')
            validate_family_result(family,document(worker_report['original_main_report']['path']),
                                   worker_report['actual_invocations'])
            report['families'][family]=dict(report=identity(worker_out/'report.json'),execution=execution,
                scenarios=worker_report['actual_invocations']['completed_scenarios'],
                native_calls=worker_report['actual_invocations']['verified_new_export_calls'])
            write_json(out/'report.json',report)
        report['image_after']=support.verify_image(image_path,out/'image-readbacks','after')
        same(support.verify_source_pins(observer),report['observer_sources']['files'],'Complete observer/oracle closure changed')
        retained,_=support.pin_sets()
        same(support.verify_pinned_files(baseline,retained),report['observer_sources']['baseline_sources'],'Baseline source closure changed')
        for family,selection in selections.items():
            same(support.select(image_path,family),selection,'Image selection changed across campaign')
        same(identity(image_path),report['runtime_report'],'Image report changed')
        same(identity(args.linux_reference_report),report['linux_reference_report'],'Linux reference changed')
        for row in report['new_sources'].values():same(identity(row['path']),row,'New wrapper source changed')
        integer(len(report['families']),7,'Full seven-family campaign incomplete')
        scenarios=sum(r['scenarios'] for r in report['families'].values())
        calls=sum(r['native_calls'] for r in report['families'].values())
        integer(scenarios,3359,'Complete scenario count differs')
        integer(calls,3571,'Complete native call count differs')
        report.update(status='PASS',full_campaign_qualified=True,qualified_scope='selected index101 ordinary-array retained caller suites',
            actual_native_calls=calls,completed_scenarios=scenarios,partial_call_count_unknown=False,
            complete_image_verified_before_and_after=True,all_original_case_vectors_and_oracles_preserved=True,
            physical_copy_and_planning_remain_original_bounded_doubles=True,
            old_caller_index75_not_used_for_new_execution=True)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:
        report['artifact_inventory']={str(p.relative_to(out)):identity(p) for p in sorted(out.rglob('*'))
                                     if p.is_file() and p!=out/'report.json' and p!=out/'report.json.new'}
        write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','actual_native_calls','completed_scenarios',
                                          'full_campaign_qualified','runtime_qualified','guest_executions')}))
    return report

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    parser.add_argument('--runtime-report',type=Path)
    parser.add_argument('--observer-repository',type=Path,required=True)
    parser.add_argument('--linux-reference-report',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--canonical-kind',choices=tuple(support.CANONICAL_ROLES),help=argparse.SUPPRESS)
    parser.add_argument('--baseline-repository',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--input-report',type=Path,help=argparse.SUPPRESS)
    parser.add_argument('--worker-family',choices=tuple(support.FAMILIES),help=argparse.SUPPRESS)
    parser.add_argument('--selection-report',type=Path,help=argparse.SUPPRESS)
    args=parser.parse_args(argv)
    if args.canonical_kind is not None:
        if (args.baseline_repository is None or args.input_report is None or args.runtime_report is not None or
                args.worker_family is not None or args.selection_report is not None or args.linux_reference_report is not None):
            parser.error('Canonical reader accepts only fixed role, baseline, observer, input receipt and output')
        canonical_worker(args)
        return
    if args.baseline_repository is not None or args.input_report is not None:
        parser.error('Canonical reader arguments cannot be mixed with a campaign')
    if args.linux_reference_report is None:
        parser.error('The full original Linux reference receipt is required')
    if args.worker_family is not None:
        if args.selection_report is None or args.runtime_report is not None:
            parser.error('Internal worker requires only its typed selection receipt')
        worker(args)
    else:
        if args.runtime_report is None or args.selection_report is not None:
            parser.error('Full campaign requires --runtime-report')
        campaign(args)

if __name__=='__main__':
    main()
