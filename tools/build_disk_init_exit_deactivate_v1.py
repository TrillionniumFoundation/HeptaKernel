#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build and independently bind the retained-resource terminal deactivation image.

The original 103-object image is checked by its original verifier. This image
keeps all of those whole objects and adds one kernel-tlb HIA owner and one
permanent 64-byte receipt. Build/readback never claims guest execution.
"""
from __future__ import annotations
import argparse
import ast
import json
import math
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit('Exit deactivation verification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import author_disk_init_exit_deactivate_v1 as author
import build_disk_init_callback_complete_v1 as previous

common = previous.common
require, sha, identity = common.require, common.sha, common.identity
read_receipt, write_json, section_bytes = common.read_receipt, common.write_json, common.section_bytes
SCHEMA = 'heptakernel.exit-deactivate-v1-image.v1'
SOURCE_SHA256 = '4654a5eb93a6f0c1fb729cfb9339140d62968430b1faa7b902f89b0c12650608'
COMPILER_SHA256 = 'b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78'
OBJECT_SHA256 = 'b6ad31d1c78fd3802ba1a1fe5fe566c2524526b8e6766d5c54b345e4bb139e74'
EXPORT = author.EXPORT


def configure(report):
    global runtime, native, snapshots, stack_checker
    if isinstance(report, (str, Path)):
        report = json.loads(Path(report).read_bytes())
    require(report['schema'] == previous.SCHEMA and report['status'] == 'BUILT' and
            report['native_linked_object_count'] == 103, 'Expected qualified original 103-object image')
    previous.configure(report['baseline']['report']['path'])
    runtime, native, snapshots = previous.runtime, previous.native, previous.snapshots
    stack_checker = previous.predecessor.module_from_path('_exit_deactivate_v1_stack',
        ROOT / 'tools/check_disk_init_exit_deactivate_v1_stack.py')


def command(output, label, argv, journal, *, pass_fds=(), timeout=900, stdin=None, isolated=False):
    argv = list(map(str, argv)); started = time.monotonic()
    stdout, stderr = output / (label + '.stdout'), output / (label + '.stderr')
    env = dict(PATH='', LC_ALL='C') if isolated else dict(os.environ, TMPDIR=str(output))
    with stdout.open('xb') as out, stderr.open('xb') as err:
        result = subprocess.run(argv, cwd=output, input=stdin, stdout=out, stderr=err,
            env=env, pass_fds=pass_fds, timeout=timeout)
    journal.append(dict(label=label, command=argv, cwd=str(output), returncode=result.returncode,
        timeout_seconds=timeout, elapsed_seconds=time.monotonic()-started,
        temporary_directory=None if isolated else str(output),
        isolated_compiler_environment=isolated, input_sha256=None if stdin is None else sha(stdin),
        inherited_descriptors=list(pass_fds), stdout=identity(stdout), stderr=identity(stderr)))
    write_json(output / 'commands.json', journal)
    require(result.returncode == 0, 'Tool failed: ' + label)
    return stdout.read_bytes()


def original(path, output=None, journal=None, *, rerun=False):
    receipt = identity(path); report = json.loads(read_receipt(receipt)); configure(report)
    matches = [r for n, r in report['source_inputs'].items()
               if n.endswith('/tools/build_disk_init_callback_complete_v1.py')]
    require(len(matches) == 1, 'Original 103-object verifier is not unique')
    verifier = matches[0]; read_receipt(verifier)
    if rerun:
        argv = [sys.executable, '-I', '-B', verifier['path'], '--verify-report', receipt['path']]
        if output is None:
            result = subprocess.run(argv, capture_output=True, timeout=900)
            require(result.returncode == 0, 'Original image readback failed: '+result.stderr.decode(errors='replace'))
            raw = result.stdout
        else:
            raw = command(output, 'verify-predecessor', argv, journal)
        checked = json.loads(raw)
        require(checked['status'] == 'BUILT' and checked['native_objects'] == 103,
                'Original verifier returned a different image scope')
    for group in ('source_inputs', 'tools'):
        for row in report[group].values(): read_receipt(row)
    for key in ('linked', 'image', 'observer', 'linker'): read_receipt(report['executable'][key])
    rows = report['executable']['executable_binding']['images'][0]['native']
    require(len(rows) == len({r['path'] for r in rows}) == 103, 'Original object inventory differs')
    for row in rows:
        require(sha(Path(row['path']).read_bytes()) == row['object_sha256'], 'Original object changed')
    require(identity(path) == receipt, 'Original image report changed')
    return report, dict(report=receipt, verifier=verifier, original_whole_objects=103,
        original_verifier_used_on_original_image=True, original_verifier_used_on_new_image=False)


def source_inputs(base):
    paths = stack_checker.source_paths() | runtime.boot_stack.source_paths() | {
        Path(__file__).resolve(), Path(previous.__file__).resolve(), Path(common.__file__).resolve(),
        ROOT / 'tools/check_disk_init_fault_controls_stack.py'}
    # Capture the actual local Python dependency closure of the new author and
    # proofs, including the retained HIA construction helper. No imports run here.
    todo = list(paths)
    while todo:
        path = todo.pop()
        if path.suffix != '.py': continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            names = ([n.name for n in node.names] if isinstance(node, ast.Import) else
                     [node.module] if isinstance(node, ast.ImportFrom) and node.module else [])
            for name in names:
                for folder in ('tools', 'tests'):
                    found = ROOT / folder / (name.replace('.', '/') + '.py')
                    if found.is_file() and found not in paths:
                        paths.add(found); todo.append(found)
    rows = {r['path']: r for r in base['source_inputs'].values()}
    rows.update({str(p.resolve()): identity(p) for p in paths})
    return dict(sorted(rows.items()))


def compile_owner(output, compiler, tools, journal):
    source = author.SOURCE.read_bytes()
    require(sha(source) == SOURCE_SHA256 and source.decode() == author.generate(), 'Native source differs')
    compiler = identity(compiler)
    require(compiler['sha256'] == COMPILER_SHA256, 'Qualified compiler differs')
    raw = [command(output, 'compile-'+str(i), [compiler['path']], journal,
                   stdin=source, isolated=True) for i in (1, 2)]
    require(raw[0] == raw[1] and len(raw[0]) == 13048 and sha(raw[0]) == OBJECT_SHA256,
            'Repeated actual native compiler outputs differ')
    obj = output / 'native-exit-deactivate.o'
    command(output, 'rename-native', [tools['objcopy']['path'], '--redefine-sym',
        'f0='+EXPORT, output / 'compile-1.stdout', obj], journal)
    result = dict(compiler=compiler, source=identity(author.SOURCE), native_object=identity(obj),
        repeated_output_sha256=OBJECT_SHA256, repeated_output_bytes=13048,
        actual_compiler_executions=2, native_host_executions=0, guest_executions=0)
    component(result, journal)
    return result


def component(part, journal):
    require(part['source'] == identity(author.SOURCE) and sha(author.SOURCE.read_bytes()) == SOURCE_SHA256,
            'Deactivation source changed')
    require(part['compiler']['sha256'] == COMPILER_SHA256, 'Compiler identity differs')
    read_receipt(part['compiler'])
    compiles = [r for r in journal if r['label'] in ('compile-1', 'compile-2')]
    require([r['label'] for r in compiles] == ['compile-1','compile-2'], 'Actual compile pair missing')
    raw = []
    for row in compiles:
        require(row['command'] == [part['compiler']['path']] and row['isolated_compiler_environment'] is True and
                row['input_sha256'] == SOURCE_SHA256 and row['returncode'] == 0 and
                read_receipt(row['stderr']) == b'', 'Compiler execution receipt differs')
        raw.append(read_receipt(row['stdout']))
    require(raw[0] == raw[1] and len(raw[0]) == 13048 and sha(raw[0]) == OBJECT_SHA256,
            'Saved actual compiler outputs differ')
    before, after = native.object_elf(raw[0]), native.object_elf(read_receipt(part['native_object']))
    require(before['sections']['.text']['data'] == after['sections']['.text']['data'], 'Renaming changed native text')
    require(not any(r['size'] for r in after['sections'].values() if r['type'] in (4,9)) and
            not any(r['name'] and r['section'] == 0 for r in after['records']), 'New owner has imports')
    text = after['sections']['.text']
    require({n for n,r in after['symbols'].items() if r['info'] == 18 and r['section'] == text['index']} == {EXPORT},
            'Native export universe differs')
    require(part['actual_compiler_executions'] == 2 and part['native_host_executions'] == part['guest_executions'] == 0,
            'Native component execution scope changed')


def selected_objects(base, part):
    rows = base['executable']['executable_binding']['images'][0]['native']
    paths = [r['path'] for r in rows] + [part['native_object']['path']]
    hashes = [r['object_sha256'] for r in rows] + [part['native_object']['sha256']]
    require(len(paths) == len(set(paths)) == len(hashes) == 104, 'Expected 104 distinct whole objects')
    return paths, hashes


def physical_binding(linked):
    physical = runtime.physical_binding(linked)
    s = physical['symbols']; start = s['exit_deactivate_receipt']; end = s['exit_deactivate_receipt_end']
    require(end == start+64 and start%8 == 0 and s['__writable_start'] <= start < end <= s['__kernel_end'],
            'New receipt physical geometry differs')
    roots = physical['resident_roots']
    require(all(end <= r['start'] or r['end'] <= start for r in roots), 'New receipt aliases a retained root')
    roots.append(dict(name='exit_deactivate_receipt',start=start,end=end,bytes=64,kind='writable'))
    roots.sort(key=lambda r:r['start'])
    return physical


def physical_transport(executable, physical, base):
    s, old_s = physical['symbols'], base['physical_binding']['symbols']
    old_roots = [r for r in base['physical_binding']['resident_roots'] if r['kind'] != 'readonly']
    roots = [r for r in physical['resident_roots'] if r['kind'] != 'readonly' and r['name'] != 'exit_deactivate_receipt']
    require(roots == old_roots, 'A retained writable root moved or changed')
    require(s['__writable_start'] == old_s['__writable_start'] == 0x400000 and
            old_s['__kernel_end'] <= s['__kernel_end'] <= 0x5df000, 'Writable arena bounds differ')
    images = [runtime.elf(read_receipt(executable[k])) for k in ('linked','image')]
    old = runtime.elf(read_receipt(base['executable']['linked']))
    for image in images:
        a,b = image['sections']['.data'],old['sections']['.data']
        require(all(a[k] == b[k] for k in ('type','flags','address','size','data')), 'Initialized writable bytes changed')
        a,b = image['sections']['.bss'],old['sections']['.bss']
        require(all(a[k] == b[k] for k in ('type','flags','address')) and a['size'] >= b['size'] and
                a['data'] == b['data'] == b'', 'Retained zero-fill storage changed')
    targets = dict(runtime.CALLS, fault_controls=previous.predecessor.EXPORT,
                   callback_complete=previous.EXPORT, exit_deactivate=EXPORT)
    del targets['callback_dispatch']; del targets['exit_publish']
    require(len(targets) == 26, 'Expected 26 direct assembly calls')
    calls = {}
    for name,target in targets.items():
        site,returned = s[name+'_call_site'],s[name+'_call_return']
        require(returned == site+5, 'Direct call boundary changed')
        code = b'\xe8'+struct.pack('<i',s[target]-returned)
        require(all(section_bytes(i,site,5) == code for i in images), 'Direct call differs: '+name)
        calls[name] = dict(site=site,returned=returned,target=target,bytes_hex=code.hex())
    bindings = {name:getattr(runtime,name+'_binding')(executable['linked']['path'],executable['image']['path'],s)
                for name in base['physical_transport']['unchanged_transport_bindings']}
    bindings['fault_publish'].update(architecture_capture_and_control_reads_remain_in_assembly=False,
        architecture_frame_capture_remains_in_assembly=True,control_register_capture_owned_by_hia=True)
    return dict(direct_assembly_calls=calls,direct_assembly_call_sites=26,unchanged_transport_bindings=bindings,
        original_writable_roots=old_roots,new_resident_root=next(r for r in physical['resident_roots'] if r['name']=='exit_deactivate_receipt'),
        original_kernel_end=old_s['__kernel_end'],actual_kernel_end=s['__kernel_end'],
        retained_original_whole_objects=103,physical_pages_released=0,claims_released=0,
        single_bsp_no_active_ap_exclusive_root_access_required=True,post_deactivation_cpl3_fault_tests=0)


def stack_proofs(executable, physical):
    result = dict(boot=runtime.boot_stack.prove(executable,physical['symbols']),
        fault=previous.predecessor.candidate_fault_proof(executable,physical),
        exit_deactivate=stack_checker.prove(executable,physical))
    require(all(r['status']=='PASS' for r in result.values()) and
            result['fault']['native_regions']==result['exit_deactivate']['native_regions']==104,
            'A stack proof omitted native object text')
    return result


def build(output, baseline_report, compiler):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),runtime_qualified=False,
        guest_executions=0,new_native_host_executions=0,new_compiler_executions=0,
        default_profile_changed=False,full_linux_acceptance='HOLD');journal=[]
    try:
        base,binding=original(baseline_report,output,journal,rerun=True)
        tools={n:base['tools'][n] for n in ('cc','ld','nm','objcopy','objdump')};tools['python']=identity(sys.executable)
        sources=source_inputs(base)
        result.update(baseline=binding,tools=tools,source_inputs=sources,input_snapshots=common.save_inputs(output,sources),
            commands=journal,caller=author.inspect(author.TARGET.read_bytes(),author.ORIGINAL.read_bytes()))
        part=compile_owner(output,compiler,tools,journal);result.update(component=part,new_compiler_executions=2)
        paths,hashes=selected_objects(base,part);source=output/'runtime.S';source.write_bytes(author.TARGET.read_bytes())
        objects=[]
        for index in range(2):
            obj=output/('runtime-%d.o'%index)
            command(output,'assemble-%d'%index,[tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',source,'-o',obj],journal)
            objects.append(obj)
        require(objects[0].read_bytes()==objects[1].read_bytes(),'Repeated assembly differs');observer=objects[0]
        raw=command(output,'disassembly',[tools['objdump']['path'],'-dr',observer],journal)
        runtime.check_assembly_disassembly(raw.decode(),observer)
        undefined=command(output,'observer-undefined',[tools['nm']['path'],'-u',observer],journal)
        wanted=set(runtime.CALLS.values())-{'native_disk_init_callback_dispatch','native_disk_init_exit_publish'}
        wanted|={previous.predecessor.EXPORT,previous.EXPORT,EXPORT,'native_syscall_capture',
                  'native_disk_init_irq_user','native_disk_init_timer_irq','__kernel_start','__kernel_end'}
        require({line.split()[-1].decode() for line in undefined.splitlines()}==wanted,'Assembly imports differ')
        linked,image,linker=output/'guest.elf',output/'guest32.elf',output/'runtime.ld'
        linker.write_bytes(read_receipt(base['executable']['linker']))
        with snapshots.sealed_objects([observer],[sha(observer.read_bytes())]) as boot, \
             snapshots.sealed_objects(paths,hashes) as objs, \
             snapshots.sealed_objects([linker],[sha(linker.read_bytes())]) as script:
            command(output,'link',[tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                '-T',script['paths'][0],'-o',linked,*boot['paths'],*objs['paths']],journal,
                pass_fds=boot['descriptors']+objs['descriptors']+script['descriptors'])
            snapshots.verify_originals([observer],boot['payloads']);snapshots.verify_originals(paths,objs['payloads'])
            snapshots.verify_originals([linker],script['payloads'])
            result['sealed_inputs']=dict(objects=104,object_sha256=hashes,native_seals=objs['seals'],
                observer_seals=boot['seals'],linker_seals=script['seals'])
        require(not command(output,'undefined',[tools['nm']['path'],'-u',linked],journal).strip(),'Unresolved symbols remain')
        command(output,'convert',[tools['objcopy']['path'],'-O','elf32-i386',linked,image],journal)
        executable=dict(linked=identity(linked),image=identity(image),observer=identity(observer),linker=identity(linker),
            executable_binding=native_image_binding(paths,hashes,linked,image))
        physical=physical_binding(linked)
        result.update(executable=executable,physical_binding=physical,
            observer_binding=common.observer_binding(observer,linked,image),
            physical_transport=physical_transport(executable,physical,base))
        write_json(output/'report.json',result)
        result['stack_proofs']=stack_proofs(executable,physical)
        result.update(status='BUILT',native_linked_object_count=104,retained_native_objects=103,
            appended_native_objects=1,external_native_call_sites=130,image_frozen_monotonic_ns=time.monotonic_ns())
        verify(result,rerun_baseline=False,rerun_stack=False)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(output/'report.json',result)
    return result


def verify(report,*,rerun_baseline=True,rerun_stack=True):
    if isinstance(report,(str,Path)):report=json.loads(Path(report).read_bytes())
    require(report['schema']==SCHEMA and report['status']=='BUILT','Expected built deactivation image')
    require((report['native_linked_object_count'],report['retained_native_objects'],report['appended_native_objects'],
             report['external_native_call_sites'])==(104,103,1,130),'Native object or call inventory changed')
    require(report['runtime_qualified'] is report['default_profile_changed'] is False and
            report['guest_executions']==report['new_native_host_executions']==0 and report['new_compiler_executions']==2,
            'Image execution scope changed')
    require(report['full_linux_acceptance']=='HOLD','Full Linux scope promotion is forbidden')
    base,binding=original(report['baseline']['report']['path'],rerun=rerun_baseline)
    require(binding==report['baseline'],'Baseline binding changed');component(report['component'],report['commands'])
    require(source_inputs(base)==report['source_inputs'],'Source inventory changed')
    require(set(report['input_snapshots'])==set(report['source_inputs']),'Snapshot inventory differs')
    for name,row in report['source_inputs'].items():
        require(read_receipt(row)==read_receipt(report['input_snapshots'][name]),'Source snapshot changed')
    require(author.inspect(author.TARGET.read_bytes(),author.ORIGINAL.read_bytes())==report['caller'],'Caller derivation differs')
    output=Path(report['output']);exe=report['executable']
    require((output/'runtime.S').read_bytes()==author.TARGET.read_bytes() and
            (output/'runtime-0.o').read_bytes()==(output/'runtime-1.o').read_bytes()==read_receipt(exe['observer']),
            'Repeated assembler output changed')
    require(read_receipt(exe['linker'])==read_receipt(base['executable']['linker']),'Linker changed')
    for key in ('linked','image'):read_receipt(exe[key])
    paths,hashes=selected_objects(base,report['component'])
    require(native_image_binding(paths,hashes,exe['linked']['path'],exe['image']['path'])==exe['executable_binding'],
            'Whole native image binding changed')
    physical=physical_binding(exe['linked']['path'])
    require(physical==report['physical_binding'] and physical_transport(exe,physical,base)==report['physical_transport'],
            'Physical transport changed')
    require(common.observer_binding(exe['observer']['path'],exe['linked']['path'],exe['image']['path'])==report['observer_binding'],
            'Complete observer binding differs')
    seals=report['sealed_inputs']
    require(seals['objects']==104 and seals['object_sha256']==hashes and
            seals['native_seals']==seals['observer_seals']==seals['linker_seals']==snapshots.ALL_SEALS,'Sealed inputs changed')
    require(set(report['stack_proofs'])=={'boot','fault','exit_deactivate'} and
            all(r['status']=='PASS' for r in report['stack_proofs'].values()),'Stack proof missing')
    if rerun_stack:require(stack_proofs(exe,physical)==report['stack_proofs'],'Stack proof changed')
    require(json.loads((output/'commands.json').read_bytes())==report['commands'],'Command journal differs')
    command_contracts(report,base)
    for row in report['commands']:
        require(row['returncode']==0 and row['cwd']==str(output),'Build command failed or moved')
        read_receipt(row['stdout']);read_receipt(row['stderr'])
    for row in report['tools'].values():read_receipt(row)
    return report


def command_contracts(report,base):
    tools=report['tools'];output=Path(report['output']);rows=report['commands']
    expected_tools={n:base['tools'][n] for n in ('cc','ld','nm','objcopy','objdump')}
    expected_tools['python']=identity(sys.executable)
    require(tools==expected_tools and output.is_absolute() and output.resolve()==output,
            'Exact tools or canonical output root changed')
    labels=['verify-predecessor','compile-1','compile-2','rename-native','assemble-0','assemble-1',
            'disassembly','observer-undefined','link','undefined','convert']
    require([r['label'] for r in rows]==labels,'Command inventory differs')
    fds=rows[8]['inherited_descriptors']
    require(type(fds) is list and len(fds)==len(set(fds))==106 and
            all(type(fd) is int and fd>=3 for fd in fds),'Sealed descriptor inventory differs')
    paths=['/proc/self/fd/'+str(fd) for fd in fds];compiler=report['component']['compiler']['path']
    observer,source,linked,image=(output/n for n in ('runtime-0.o','runtime.S','guest.elf','guest32.elf'))
    argv=[
        [sys.executable,'-I','-B',report['baseline']['verifier']['path'],'--verify-report',report['baseline']['report']['path']],
        [compiler],[compiler],
        [tools['objcopy']['path'],'--redefine-sym','f0='+EXPORT,str(output/'compile-1.stdout'),str(output/'native-exit-deactivate.o')],
        [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(source),'-o',str(observer)],
        [tools['cc']['path'],'-m64','-c','-nostdlib','-fno-pie',str(source),'-o',str(output/'runtime-1.o')],
        [tools['objdump']['path'],'-dr',str(observer)],[tools['nm']['path'],'-u',str(observer)],
        [tools['ld']['path'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',paths[-1],
            '-o',str(linked),*paths[:-1]],
        [tools['nm']['path'],'-u',str(linked)],[tools['objcopy']['path'],'-O','elf32-i386',str(linked),str(image)]]
    keys={'label','command','cwd','returncode','timeout_seconds','elapsed_seconds','temporary_directory',
          'isolated_compiler_environment','input_sha256','inherited_descriptors','stdout','stderr'}
    for index,(row,expected) in enumerate(zip(rows,argv,strict=True)):
        compiling=index in (1,2)
        require(set(row)==keys and row['command']==expected and row['cwd']==str(output) and
                row['timeout_seconds']==900 and row['returncode']==0 and
                row['temporary_directory']==(None if compiling else str(output)) and
                row['isolated_compiler_environment'] is compiling and
                row['input_sha256']==(SOURCE_SHA256 if compiling else None) and
                row['inherited_descriptors']==(fds if index==8 else []),'Recorded command attribution differs')
        require(type(row['elapsed_seconds']) in (int,float) and math.isfinite(row['elapsed_seconds']) and
                row['elapsed_seconds']>=0,'Invalid command duration')
        for stream in ('stdout','stderr'):
            require(row[stream]['path']==str(output/(row['label']+'.'+stream)),'Command log path differs')


def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('baseline-report','compiler','output','verify-report'):parser.add_argument('--'+name,type=Path)
    args=parser.parse_args()
    if args.verify_report:
        require(not any((args.baseline_report,args.compiler,args.output)),'Readback arguments conflict')
        report=verify(args.verify_report)
    else:
        require(all((args.baseline_report,args.compiler,args.output)),'Missing build argument')
        report=build(args.output,args.baseline_report,args.compiler)
    print(json.dumps(dict(status=report['status'],native_objects=104,assembly_calls=26,
        image=report['executable']['image'],stack_statuses={k:v['status'] for k,v in report['stack_proofs'].items()},
        actual_compiler_executions=2,guest_executions=0,physical_pages_released=0),sort_keys=True))


# Independent full binding of all 104 native objects and both final ELF formats.
def native_image_binding(paths,hashes,linked,image):
    images=[runtime.elf(Path(p).read_bytes()) for p in (linked,image)]
    require([i['bits'] for i in images]==[64,32],'Actual image formats differ')
    rows=[];metadata={};exports={}
    for index,(path,digest) in enumerate(zip(paths,hashes,strict=True)):
        raw=Path(path).read_bytes();require(sha(raw)==digest and struct.unpack_from('<HHI',raw,16)==(1,62,1),'Native object differs')
        parsed=native.object_elf(raw);text=parsed['sections']['.text']
        public={n:r for n,r in parsed['symbols'].items() if r['info']==18 and r['section']==text['index']}
        require(public and not set(public)&set(exports),'Native exports collide or vanish')
        bases={images[0]['symbols'][n]['value']-r['value'] for n,r in public.items()}
        require(len(bases)==1,'Whole native text placement differs');base=bases.pop();wanted=bytearray(text['data'])
        rel=parsed['sections'].get('.rela.text',dict(size=0,data=b''));calls=[];touched=set()
        require(all(not r['size'] or n=='.rela.text' for n,r in parsed['sections'].items() if r['type'] in (4,9)),
                'Native object has unmodeled relocation sections')
        for at in range(0,rel['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',rel['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted) and
                    wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4),'Unmodeled native call relocation')
            require(not touched&set(range(offset,offset+4)),'Overlapping native relocations');touched.update(range(offset,offset+4))
            symbol=parsed['records'][info>>32];require(symbol['section']==0,'External call has a local target')
            name=symbol['name'];dest=images[0]['symbols'][name]
            require(dest['info']==18 and dest['section']==images[0]['sections']['.text']['index'],'Native import is not an executable native export')
            address=dest['value'];delta=address+addend-base-offset;require(-(1<<31)<=delta<1<<31,'Native rel32 overflow')
            struct.pack_into('<i',wanted,offset,delta);calls.append(dict(offset=offset,target=name,address=address,displacement=delta))
        for final in images:
            require(section_bytes(final,base,len(wanted))==wanted,'Complete loaded native text differs')
            for name,row in public.items():
                actual=final['symbols'][name]
                require(actual['value']==base+row['value'] and actual['section']==final['sections']['.text']['index'] and
                        all(actual[k]==row[k] for k in ('info','other','size')),'Native export symbol differs')
        row=dict(path=str(Path(path).resolve()),object_sha256=digest,text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports={n:base+r['value'] for n,r in public.items()},relocations=calls,metadata_blocks=[])
        exports.update(row['exports'])
        for name,section in parsed['sections'].items():
            if name.startswith('.hia.'):
                require(index < 101, 'New scalar helper has unexpected metadata')
                target=name
                require((section['type'],section['flags'],section['alignment'])==(1,0,8) and section['size']%8==0,'Metadata geometry differs')
                data=metadata.setdefault(target,bytearray())
                row['metadata_blocks'].append(dict(section=target,source_section=name,offset=len(data),bytes=section['size'],sha256=sha(section['data'])))
                data.extend(section['data'])
            elif section['flags']&2 and name!='.text':require(section['size']==0,'Native object has unmodeled allocated storage')
        rows.append(row)
    require(len(rows)==104 and sum(len(r['relocations']) for r in rows[:101])==130 and
            not any(row['relocations'] for row in rows[101:]),
            'Full original/new object-call inventory differs')
    require(all(a['text_base']+a['text_bytes']<=b['text_base'] for a,b in zip(rows,rows[1:])),'Whole native text overlaps or reordered')
    meta={};bound=[]
    for final in images:
        actual={n:r['value'] for n,r in final['symbols'].items() if r['info']==18 and r['section']==final['sections']['.text']['index']}
        require(actual==exports,'Final native export universe differs')
        require({n for n in final['sections'] if n.startswith('.hia.')}==set(metadata),'Metadata section universe differs')
        for name,data in metadata.items():
            s=final['sections'][name]
            require((s['type'],s['flags'],s['alignment'],s['address'])==(1,0,8,0) and s['data']==data,'Complete metadata differs: '+name)
            meta[name]=dict(bytes=len(data),sha256=sha(data),alignment=8)
        loads=[{k:s[k] for k in ('type','flags','address','physical','file_bytes','memory_bytes','alignment')}
               for s in final['segments'] if s['type']==1]
        bound.append(dict(bits=final['bits'],native=rows,load_segments=loads))
    expected_allocated = {'.multiboot': (1, 2), '.text': (1, 6), '.rodata': (1, 2),
                          '.data': (1, 3), '.bss': (8, 3)}
    allocated = []
    for final in images:
        selected = {name: section for name, section in final['sections'].items() if section['flags'] & 2}
        require(set(selected) == set(expected_allocated), 'Final allocated section universe differs')
        require([segment['type'] for segment in final['segments']] == [1, 1] and
                [segment['flags'] for segment in final['segments']] == [5, 6],
                'Final program-header universe differs')
        layout = {}
        for name, section in sorted(selected.items()):
            require((section['type'], section['flags']) == expected_allocated[name] and section['size'] > 0,
                    'Final allocated section kind or permissions differ: ' + name)
            layout[name] = {key: section[key] for key in ('type', 'flags', 'address', 'size', 'alignment')}
            layout[name]['sha256'] = sha(section['data'])
        allocated.append(layout)
    require(allocated[0] == allocated[1] and bound[0]['load_segments'] == bound[1]['load_segments'],
            'ELF32 altered allocated bytes or PT_LOAD geometry')
    return dict(images=bound,all_native_text_bytes_bound=True,allocated_sections_identical=True,
        complete_allocated_section_binding=allocated[0],exact_allocated_section_universe=True,
        whole_native_metadata=meta,native_objects=104,native_external_call_sites=130,
        original_whole_objects_retained=103,appended_whole_objects=1,
        original_metadata_aggregates_preserved=True,unified_mixed_profile_gate_claimed=False)

if __name__ == "__main__":
    main()
