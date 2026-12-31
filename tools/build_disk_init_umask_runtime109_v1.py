#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compose the protected singleton-fs bootstrap and nr95 path over runtime105."""
from __future__ import annotations
import argparse,fnmatch,json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Runtime109 requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_uname_runtime107_v1 as base
import author_disk_init_umask_runtime109_v1 as author
import disk_init_umask_runtime109_objects_v1 as objects
import disk_init_umask_runtime109_components_v1 as components
import disk_init_umask_runtime109_binding_v1 as cold_binding
import disk_init_umask_runtime109_observer_v1 as observer_binding
import disk_init_umask_runtime109_entry_v1 as entry_binding
import check_disk_init_umask_runtime109_v1_stack as syscall_stack
import check_disk_init_umask_runtime109_v1_callback_stack as callback_stack
from hia_python_imports import local_import_closure

native,previous,original,uname=base.native,base.previous,base.original,base.uname
identity,sha,require,same,checked,save,read=base.identity,base.sha,base.require,base.same,base.checked,base.save,base.read
SCHEMA='heptakernel.disk-init-umask-runtime109-build.v1'
FALSE_CLAIMS=('runtime_qualified','guest_qualified','default_runtime_integrated',
              'default_runtime_adopted','unified_mixed_profile_gate_claimed')
INPUTS=('baseline','route','initializer','frame_build','frame_execution')

def source_inputs(baseline,route,initializer,frame):
    paths=local_import_closure(ROOT,[Path(__file__).resolve()])|set(author.render())|{
        Path(author.__file__),original.LINKER,author.OLD_BOOT,
        ROOT/'compatibility/disk-init-umask-frame-v1-abi.json',ROOT/'compatibility/disk-init-fs-umask-boot-v1-abi.json'}
    rows={}
    for group in (baseline['source_inputs'],route['source_inputs'],initializer['source_inputs'],frame['source_inputs']):
        for row in group.values():
            checked(row);require(row['path'] not in rows or rows[row['path']]==row,'Conflicting source identity')
            rows[row['path']]=row
    for path in paths:
        row=identity(path);require(row['path'] not in rows or rows[row['path']]==row,'Source changed during collection')
        rows[row['path']]=row
    return dict(sorted(rows.items()))

def proofs(executable):
    linked,image=(executable[k]['path'] for k in ('linked','image'))
    physical=original.physical_binding(linked);symbols=physical['symbols']
    cold=cold_binding.binding(linked,image,symbols)
    require(cold['physical_binding']==physical and cold['assembly_calls_bound']==27,'Original cold path differs')
    require(cold['retained_native_call_binding']['bridge']['target_symbol']==author.EXPORT,'Wrong nr95 route')
    adapted=cold['retained_bindings']
    transport={name:(adapted[name] if name in adapted else getattr(original,name+'_binding')(linked,image,symbols))
               for name in previous.previous.RETAINED_BINDINGS if name!='timer'}
    transport['memory_commit']=cold['memory_commit_binding']
    transport['loader_alias_retire']=cold['configuration_binding']['loader_alias_retire_binding']
    transport['pages_start_alias']=adapted['pages_start_alias']
    entry=entry_binding.binding(linked,image,symbols)
    boot=original.boot_stack.prove(executable,symbols)
    fault=original.fault_stack.prove(executable,physical,expected_capture_kind='hia-fault-publish-v1')
    syscall=syscall_stack.prove(executable,physical,callback_kind='native-dispatch')
    callback=callback_stack.prove(executable,physical)
    require(all(r['native_regions']==109 for r in (boot,fault,syscall,callback)),'Incomplete image stack input')
    require(boot['required_stack_bytes']<=65536 and boot['configured_stack_bytes']==65536,'Boot stack policy changed')
    parsed=[native.image_elf(checked(executable[k])) for k in ('linked','image')]
    same(uname.image_symbols(parsed),symbols,'ELF32/64 symbols differ')
    return dict(physical_binding=physical,cold_memory_binding=cold,retained_transport_bindings=transport,
        user_entry_binding=entry,boot_stack_proof=boot,fault_stack_proof=fault,
        syscall_stack_proof=syscall,callback_stack_proof=callback,
        complete_observer_bytes=observer_binding.observer_bytes_binding(executable),
        normal_return_binding=uname.normal_return_binding(parsed,symbols),
        actual_callback_calls=observer_binding.observer_linked_calls(checked(executable['observer']),linked,image),
        static_only=True,guest_executions=0,full_linux_acceptance='HOLD')

def descriptor_binding(sealing,selected,script):
    native_fds,host=sealing['native_descriptors'],sealing['host_descriptors']
    require(len(native_fds)==109 and len(host)==2 and len(set(native_fds+host))==111,'Bad descriptor inventory')
    require(all(type(v) is int and v>=0 for v in native_fds+host),'Invalid descriptor')
    require(sealing['native_seals']==sealing['host_seals']==15,'Input descriptors not sealed')
    same(sealing['object_sha256'],selected['object_sha256'],'Sealed bytes differ')
    same(script,author.linker_bytes(native_fds[101:109]),'Linker selectors differ')
    paths=['/proc/self/fd/'+str(v) for v in native_fds+host]
    for fd in native_fds[101:109]:
        same([p for p in paths if fnmatch.fnmatchcase(p,author.descriptor_pattern(fd))],
             ['/proc/self/fd/'+str(fd)],'Metadata selector is not a singleton')
    return dict(sealed_native_objects=109,sealed_host_objects=2,metadata_owner_indices=list(range(101,109)),
                singleton_selectors=True,actual_linker_script_bound=True)

def link(output,baseline,parts,selected,tools,commands):
    observer=output/'observer.o'
    with uname.sealed_objects([author.BOOT],[identity(author.BOOT)['sha256']]) as assembly:
        uname.run(output,'assemble',[tools['as']['path'],'--64','-o',observer,assembly['paths'][0]],
                  commands,pass_fds=assembly['descriptors'])
        uname.verify_originals([author.BOOT],assembly['payloads'])
        assembly_sealing=dict(descriptors=assembly['descriptors'],seals=assembly['seals'],source=identity(author.BOOT))
    require(len(observer_binding._observer_calls(observer.read_bytes()))==1,'Expected one nr95 dispatcher callback')
    observer_providers=observer_binding.observer_provider_bindings(selected,observer.read_bytes())
    script,linked,image=output/'runtime109.ld',output/'guest.elf',output/'guest32.elf'
    with uname.sealed_objects(selected['object_paths'],selected['object_sha256']) as bound:
        script.write_bytes(author.linker_bytes(list(bound['descriptors'])[101:109]))
        with uname.sealed_objects([observer,script],[identity(observer)['sha256'],identity(script)['sha256']]) as host:
            sealing=dict(native_descriptors=list(bound['descriptors']),host_descriptors=list(host['descriptors']),
                native_seals=bound['seals'],host_seals=host['seals'],object_sha256=bound['sha256'])
            descriptors=descriptor_binding(sealing,selected,script.read_bytes())
            uname.run(output,'link',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                '-T',host['paths'][1],'-o',linked,host['paths'][0],*bound['paths']],commands,
                pass_fds=bound['descriptors']+host['descriptors'])
            uname.verify_originals([observer,script],host['payloads'])
        uname.verify_originals(selected['object_paths'],bound['payloads'])
    require(not uname.run(output,'undefined',[tools['nm']['path'],'-u',linked],commands).strip(),'Unresolved symbols')
    uname.run(output,'convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],commands)
    return dict(linked=identity(linked),image=identity(image),observer=identity(observer),linker=identity(script),
        assembly_sealing=assembly_sealing,sealed_inputs=sealing,descriptor_binding=descriptors,
        observer_provider_binding=observer_providers,
        executable_binding=objects.composition_binding(baseline,parts,linked,image),
        image_frozen_monotonic_ns=time.monotonic_ns())

def verify_journals(report,baseline):
    output=Path(report['output']);executable=report['executable'];tools=report['tools']
    same(tools,uname.tools_for(base.ancestors(baseline)[2]),'Host tools changed')
    assembly,sealing=executable['assembly_sealing'],executable['sealed_inputs']
    require(len(assembly['descriptors'])==1 and assembly['seals']==15,'Assembly source was not sealed')
    same(assembly['source'],identity(author.BOOT),'Assembly source differs')
    fd=lambda value:'/proc/self/fd/'+str(value)
    native_fds,host=sealing['native_descriptors'],sealing['host_descriptors']
    linked,image=(executable[k]['path'] for k in ('linked','image'))
    specs=[('assemble',[tools['as']['path'],'--64','-o',executable['observer']['path'],fd(assembly['descriptors'][0])],assembly['descriptors']),
      ('link',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',fd(host[1]),
               '-o',linked,fd(host[0]),*map(fd,native_fds)],native_fds+host),
      ('undefined',[tools['nm']['path'],'-u',linked],[]),
      ('convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],[])]
    require(len(report['commands'])==4,'Host command inventory differs')
    for row,(label,argv,fds) in zip(report['commands'],specs,strict=True):
        same((row['label'],row['command'],row['inherited_descriptors']),(label,argv,list(fds)),'Host command changed')
        same((row['cwd'],row['environment'],row['timeout_seconds']),(str(output),{'PATH':''},120),'Host environment differs')
    require(len(report['readers'])==1,'Expected one original105 saved reader')
    row=report['readers'][0];script=Path(baseline['source_inputs']['tools/build_disk_init_user_entry_runtime_v1.py']['path']).resolve()
    wanted=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(script),'--verify-only',report['inputs']['baseline']['path']]
    same((row['label'],row['command'],row['cwd'],row['environment'],row['timeout_seconds']),
        ('baseline105-readback',wanted,str(script.parent.parent),
         base.reader_environment(output/'reader-temporary/baseline105-readback'),7200),'Original105 reader changed')
    same(row['inputs'],dict(script=identity(script),report=report['inputs']['baseline'],python=identity(sys.executable)),
         'Original105 reader inputs changed')
    require(not checked(row['stderr']).strip(),'Original105 reader emitted errors')
    result=json.loads(checked(row['stdout']))
    require(result['status']=='BUILT' and result['native_linked_object_count']==105
            and result['hia_compiler_invocations']==result['guest_executions']==0,'Original105 reader result differs')
    for row in report['commands']+report['readers']:
        require(type(row['exit_code']) is int and row['exit_code']==0 and row['timed_out'] is False,'Failed subprocess')
        require(type(row['elapsed_seconds']) in (int,float) and 0<=row['elapsed_seconds']<86400,'Bad duration')
        for stream in ('stdout','stderr'):
            require(row[stream]['path']==str(output/(row['label']+'.'+stream)),'Stream escaped output')
            checked(row[stream])
    require(checked(report['commands'][2]['stdout']).strip()==b'','Unresolved native symbols')

def verify(path_or_report):
    report=read(path_or_report) if isinstance(path_or_report,(str,Path)) else path_or_report
    require(report['schema']==SCHEMA and report['status']=='BUILT','Incomplete109 build')
    require(report['native_linked_object_count']==109 and report['full_linux_acceptance']=='HOLD'
            and all(report[k] is False for k in FALSE_CLAIMS),'Build scope differs')
    require(report['hia_compiler_invocations']==report['new_native_calls']==report['guest_executions']==0,'Static build claims calls')
    require(type(report['executable']['image_frozen_monotonic_ns']) is int and
            report['executable']['image_frozen_monotonic_ns']>0,'Image freeze missing')
    previous.verify_artifact_manifest(report)
    require(set(report['inputs'])==set(INPUTS),'Input reports differ')
    for row in report['inputs'].values():checked(row)
    baseline=base.baseline105(report['inputs']['baseline']['path'])
    route,initializer,frame,parts,evidence=components.components(report['inputs'])
    components.compiler_bindings(baseline,route,initializer,frame)
    same(report['component_native_evidence'],evidence,'Native evidence changed')
    same(report['source_derivation'],author.check(),'Source derivation changed')
    sources=source_inputs(baseline,route,initializer,frame)
    same(report['source_inputs'],sources,'Complete source closure changed')
    for number,row in enumerate(sources.values()):
        same((Path(report['output'])/'inputs'/(str(number)+'.source')).read_bytes(),checked(row),'Saved source differs')
    selected=objects.inventory(baseline,parts)
    same(report['inventory_extension'],selected,'Object inventory differs')
    same(report['provider_binding'],objects.providers(baseline,route,selected),'Provider ownership differs')
    executable=report['executable']
    for key in ('linked','image','observer','linker'):checked(executable[key])
    same(executable['descriptor_binding'],descriptor_binding(executable['sealed_inputs'],selected,checked(executable['linker'])),
         'Descriptor binding changed')
    same(executable['observer_provider_binding'],observer_binding.observer_provider_bindings(selected,checked(executable['observer'])),
         'Assembly provider graph changed')
    same(executable['executable_binding'],objects.composition_binding(baseline,parts,executable['linked']['path'],executable['image']['path']),
         'Complete image binding changed')
    same(report['proofs'],proofs(executable),'Whole-image proof changed')
    same(read(Path(report['output'])/'commands.json'),report['commands'],'Host command journal changed')
    same(read(Path(report['output'])/'readers.json'),report['readers'],'Saved reader journal changed')
    verify_journals(report,baseline);previous.verify_artifact_manifest(report)
    return report

def build(args):
    supplied={name:getattr(args,name+'_report') for name in INPUTS}
    output=base.safe_output(args.output,tuple(supplied.values()));output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='BUILDING',output=str(output),native_linked_object_count=109,
        hia_compiler_invocations=0,new_native_calls=0,guest_executions=0,full_linux_acceptance='HOLD',
        commands=[],readers=[],**dict.fromkeys(FALSE_CLAIMS,False))
    try:
        report['inputs']={name:identity(path) for name,path in supplied.items()}
        baseline=base.baseline105(supplied['baseline'],output=output,journal=report['readers'])
        route,initializer,frame,parts,evidence=components.components(report['inputs'])
        original101=base.ancestors(baseline)[2]
        components.compiler_bindings(baseline,route,initializer,frame)
        selected=objects.inventory(baseline,parts);sources=source_inputs(baseline,route,initializer,frame)
        tools=uname.tools_for(original101);same(tools['python'],identity(sys.executable),'Interpreter differs')
        report.update(source_derivation=author.check(),source_inputs=sources,tools=tools,
            component_native_evidence=evidence,inventory_extension=selected,
            provider_binding=objects.providers(baseline,route,selected))
        (output/'inputs').mkdir()
        for number,row in enumerate(sources.values()):(output/'inputs'/(str(number)+'.source')).write_bytes(checked(row))
        report['executable']=link(output,baseline,parts,selected,tools,report['commands'])
        report['proofs']=proofs(report['executable']);save(output/'proofs.json',report['proofs'])
        report.update(status='BUILT',artifact_manifest=previous.artifact_manifest(output));verify(report)
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:save(output/'report.json',report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    for name in INPUTS:parser.add_argument('--'+name.replace('_','-')+'-report',type=Path)
    parser.add_argument('--output',type=Path);parser.add_argument('--verify-only',type=Path);args=parser.parse_args()
    if args.verify_only:
        require(not args.output and not any(getattr(args,n+'_report') for n in INPUTS),'Choose build or saved readback')
        result=verify(args.verify_only)
    else:
        require(args.output and all(getattr(args,n+'_report') for n in INPUTS),'Need all five reports and fresh output')
        result=build(args)
    print(json.dumps({k:result[k] for k in ('schema','status','output','native_linked_object_count',
                     'hia_compiler_invocations','guest_executions')},sort_keys=True))
if __name__=='__main__':main()
