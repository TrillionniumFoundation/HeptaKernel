#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Isolated PC/Q35 qualification of the privileged HIA workspace terminal."""
from __future__ import annotations
import argparse, ast, dataclasses, hashlib, json, os, re, shutil, subprocess, sys, time
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions must remain enabled')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tools'), str(ROOT/'tests')]
import bootstrap_hia_kernel as kernel
import check_disk_init_boot_stack as stack
import archive_qualified_qemu as qualified_qemu
from virtio_blk_legacy_support import elf
SOURCE = ROOT/'src/default_task_workspace_activation.hepta'
BOOT = ROOT/'arch/x86_64/workspace_activation_test.S'
LINKER = ROOT/'tests/default_task_workspace_activation.ld'
STACK_TEST = ROOT/'tests/test_default_task_workspace_activation_stack.py'
SCHEMA = 'heptakernel.workspace-activation-guest.v1'
CASES = (
 (0,'map-and-read-all-pages',0),(1,'wrong-live-root',9),
 (2,'snapshot-aliases-live-root',6),(3,'non-workspace-candidate-change',10),
 (4,'lower-guard-present',10),(5,'workspace-user-bit',10),
 (6,'workspace-nx-missing',10),(7,'stale-complete-snapshot',9),
 (8,'interrupts-enabled',16),(9,'global-translations-enabled',6),
 (10,'unaligned-root',6),(11,'repeat-installation-refused',0),
 (12,'hardware-lower-guard',0),(13,'hardware-upper-guard',0),
 (14,'hardware-nx-fetch',0),(15,'hardware-supervisor-only',0),
 (16,'hardware-ad-preserved',0),(17,'partial-live-snapshot-overlap',6),
 (18,'resident-extent-short',6),(19,'last-workspace-leaf-invalid',10),
 (20,'last-table-word-invalid',10),(21,'workspace-already-present',10),
 (22,'nonpresent-software-word-ad-change',9),(23,'nonleaf-directory-dirty-change',9),
 (24,'write-protect-disabled',6),(25,'execute-disable-disabled',6))
sha = lambda raw: hashlib.sha256(raw).hexdigest()

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=sha(raw))

def save(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')

def source_paths():
    pending,seen=[Path(__file__).resolve(),Path(kernel.__file__),Path(stack.__file__)],set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT);seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):modules=[r.name for r in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:modules=[node.module]
            else:continue
            for name in modules:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for base in (ROOT,ROOT/'tests',ROOT/'tools'):
                    if (base/suffix).is_file():pending.append(base/suffix)
    seen.update((SOURCE,BOOT,LINKER,STACK_TEST,kernel.LOCK,stack.POLICY))
    return sorted(seen)

def run_command(directory,label,arguments,*,input_bytes=None,env=None,timeout=60):
    directory=Path(directory);arguments=list(map(str,arguments));started=time.monotonic()
    try:
        result=subprocess.run(arguments,input=input_bytes,capture_output=True,env=env,timeout=timeout)
        row=dict(arguments=arguments,returncode=result.returncode,elapsed_seconds=time.monotonic()-started)
        (directory/(label+'.stdout')).write_bytes(result.stdout)
        (directory/(label+'.stderr')).write_bytes(result.stderr)
        save(directory/(label+'.command.json'),row)
        assert result.returncode==0,(label,row,result.stderr.decode(errors='replace'))
        return result.stdout
    except subprocess.TimeoutExpired as error:
        (directory/(label+'.stdout')).write_bytes(error.stdout or b'')
        (directory/(label+'.stderr')).write_bytes(error.stderr or b'')
        save(directory/(label+'.command.json'),dict(arguments=arguments,status='TIMEOUT',elapsed_seconds=time.monotonic()-started))
        raise

def compile_module(output,compiler,source):
    output.mkdir(parents=True,exist_ok=False);(output/'source.hepta').write_bytes(source)
    environment={'PATH':''}
    if 'TMPDIR' in os.environ:environment['TMPDIR']=os.environ['TMPDIR']
    versions=[run_command(output,f'compile-{i}',[compiler],input_bytes=source,env=environment) for i in range(2)]
    assert versions[0]==versions[1] and versions[0].startswith(b'\x7fELF')
    assert all(not (output/f'compile-{i}.stderr').read_bytes() for i in range(2))
    native=output/'activation.o';native.write_bytes(versions[0]);parsed=elf(versions[0])
    assert not any(r['info']>>4 in (1,2) and not r['section'] for n,r in parsed['symbols'].items() if n)
    assert not any(s['size'] for s in parsed['sections'].values() if s['type'] in (4,9))
    return native,parsed

def atomic_projection(ins):
    assert ins.operation=='lock',ins.operation
    assert ins.raw==bytes.fromhex('f0480fb10a'),(ins.raw.hex(),ins.operands)
    assert ins.operands=='cmpxchg QWORD PTR [rdx],rcx',ins.operands
    return dataclasses.replace(ins,operation='nop',operands='')

def stack_bound(parsed,decoder,source):
    text=parsed['sections']['.text'];decoded=stack.decode(text['data'],text['address'],decoder)
    # Only this exact atomic encoding is modeled as stack-neutral. The model
    # retains its address, length and bytes; the actual ELF is never rewritten.
    modeled=dict(decoded);atomic_sites=[]
    for address,ins in decoded.items():
        if ins.operation=='lock':
            modeled[address]=atomic_projection(ins)
            atomic_sites.append(dict(address=address,bytes=ins.raw.hex(),operands=ins.operands))
    assert len(atomic_sites)==2,atomic_sites
    symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    analyzer=stack.Analyzer(modeled,[(text['address'],text['address']+text['size'])],symbols,-1,65536)
    bound=analyzer.function(symbols['f0'])
    assert bound['return_sites'] and not analyzer.handoff_sites
    bodies=list(re.finditer(rb'^fn ([A-Za-z_0-9]+)\([^\n]*\n[\s\S]*?^end\n',source,re.M))
    names=[body[1].decode() for body in bodies]
    assert names==['f0','wa_extent','wa_disjoint','wa_geometry','wa_mode','wa_load',
        'wa_parent','wa_parents','wa_leaf','wa_same_current','wa_workspace_word',
        'wa_fixed_absent','wa_tables','wa_reload','wa_rollback','wa_install']
    starts=sorted(address for address,mode in analyzer.functions if mode=='native')
    assert len(starts)==len(bodies)+1==len(analyzer.functions)==17
    assert starts[-1]==symbols['f0'] and starts[0]==text['address']
    by_address=dict(zip(starts,names+['export:f0']))
    functions=[]
    for body,address in zip(bodies,starts):
        result=analyzer.function(address)
        calls=sorted(result['calls'],key=lambda row:row['address'])
        actual=[by_address[row['target']] for row in calls]
        expected=[name.decode() for name in re.findall(rb'"function":"([A-Za-z_0-9]+)"',body[0])]
        assert actual==expected,(by_address[address],actual,expected)
        functions.append(dict(name=by_address[address],address=address,bytes=result['bytes'],
            source_body_sha256=sha(body[0]),calls=calls))
    assert [by_address[row['target']] for row in bound['calls']]==['f0']
    for site in atomic_sites:
        owners=[by_address[address] for address,end in zip(starts,starts[1:])
                if address<=site['address']<end]
        assert len(owners)==1 and owners[0] in ('wa_install','wa_rollback'),owners
        site['function']=owners[0]
    assert {site['function'] for site in atomic_sites}=={'wa_install','wa_rollback'}
    required=3*(bound['bytes']+8)+4096;assert required<=65536
    return dict(status='PASS',complete_native_bound=bound['bytes'],required=required,
        capacity=65536,capacity_multiple=3,reserve=4096,call_return_bytes=8,
        reachable_functions=len(analyzer.functions),critical_chain=bound['chain'],
        complete_function_call_order=functions,
        compiler_trap_sites=sorted(analyzer.trap_sites),exactly_modeled_atomic_sites=atomic_sites,
        original_analyzer=identity(Path(stack.__file__)),isolated_boot_only=True,
        default_runtime_four_stacks_qualified=False)

def link_guest(directory,native,native_parsed,number,expected,tools):
    directory.mkdir(parents=True,exist_ok=False)
    observer,guest,image=directory/'observer.o',directory/'guest.elf',directory/'guest32.elf'
    run_command(directory,'assemble',[tools['cc'],'-m64','-c','-nostdlib','-fno-pie',
        f'-DWA_CASE={number}',f'-DWA_EXPECTED={expected}',BOOT,'-o',observer])
    run_command(directory,'link',[tools['ld'],'-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
        '-T',LINKER,'-o',guest,observer,native])
    run_command(directory,'elf32',[tools['objcopy'],'-O','elf32-i386',guest,image])
    parsed=elf(guest.read_bytes());symbols={name:row['value'] for name,row in parsed['symbols'].items()}
    original=native_parsed['sections']['.text'];final=parsed['sections']['.text']
    base=symbols['f0']-native_parsed['symbols']['f0']['value']+original['address'];offset=base-final['address']
    assert original['flags']&7==final['flags']&7==6
    assert 0<=offset and offset+original['size']<=final['size']
    assert final['data'][offset:offset+original['size']]==original['data']
    call_offset=symbols['activation_call']-final['address']
    assert 0<=call_offset and call_offset+5<=final['size']
    call_raw=final['data'][call_offset:call_offset+5]
    assert call_raw[0]==0xe8 and symbols['activation_return']==symbols['activation_call']+5
    call_target=symbols['activation_return']+int.from_bytes(call_raw[1:],'little',signed=True)
    assert call_target==symbols['f0']
    extracted=directory/'guest32.text'
    run_command(directory,'read32text',[tools['objcopy'],'-O','binary','-j','.text',image,extracted])
    assert extracted.read_bytes()==final['data']
    assert symbols['tables']%4096==symbols['before_tables']%4096==symbols['candidate_tables']%4096==0
    assert symbols['tables']>=0x400000 and symbols['resident_end']<=0x5de000
    assert symbols['before_tables']==symbols['tables']+24576
    assert symbols['candidate_tables']==symbols['before_tables']+24576
    assert symbols['stack_top']-symbols['stack_bottom']==65536
    return image,dict(guest=identity(guest),image=identity(image),
        native_complete_text_sha256=sha(original['data']),native_text_address=base,
        native_text_bytes=original['size'],complete_native_text_identical=True,
        final_text_read_execute_only=True,activation_call_bytes=call_raw.hex(),
        activation_call_target=call_target,activation_call_exact_f0=True,
        elf32_elf64_complete_text_equal=True,symbols={name:symbols[name] for name in
        ('tables','before_tables','candidate_tables','live_before','resident_end',
         'stack_top','stack_bottom','activation_call','activation_return')})

def guest_run(directory,image,machine,qemu,expected,*,control=False):
    arguments=[qemu,'-machine',machine,'-cpu','qemu64','-smp','1','-m','64M','-accel','tcg',
        '-display','none','-serial','none','-monitor','none','-no-reboot','-device',
        'isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio','-global',
        'isa-debugcon.iobase=0xe9','-kernel',str(image)]
    row=dict(machine=machine,status='FAIL',arguments=arguments,control=control);started=time.monotonic()
    try:
        result=subprocess.run(arguments,stdin=subprocess.DEVNULL,capture_output=True,timeout=25)
        (directory/f'{machine}.stdout').write_bytes(result.stdout)
        (directory/f'{machine}.stderr').write_bytes(result.stderr)
        row.update(returncode=result.returncode,stdout=result.stdout.decode(errors='replace'),
                   stderr=result.stderr.decode(errors='replace'))
        assert (result.returncode,result.stdout)==((35,b'WA:FAIL\n') if control else (33,expected)),row
        row['status']='DETECTED' if control else 'PASS';return row
    except subprocess.TimeoutExpired as error:
        row['status']='TIMEOUT'
        (directory/f'{machine}.stdout').write_bytes(error.stdout or b'')
        (directory/f'{machine}.stderr').write_bytes(error.stderr or b'')
        raise
    finally:
        row['elapsed_seconds']=time.monotonic()-started;save(directory/f'{machine}.json',row)

def controls(source):
    old=b'  checked:u64 = call(tr,tb,tc) {"function":"wa_tables"}'
    assert source.count(old)==1
    bypass=source.replace(old,b'  checked:u64 = const() {"value":0}')
    old=b'  observed:u64 = x86.atomic.cmpxchg64(address,zero,value)'
    assert source.count(old)==1
    no_store=source.replace(old,b'  observed:u64 = x86.atomic.cmpxchg64(address,zero,zero)')
    return (('preflight-deleted',bypass,20,10),('mapping-store-deleted',no_store,0,0))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kernel-compiler-dir',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--qemu-wrapper',type=Path)
    parser.add_argument('--qemu-binary',type=Path)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='FAIL',cases=[],controls=[],default_runtime_changed=False,
        full_linux_acceptance='HOLD',ordinary_producer_integration_qualified=False,
        physical_ram_ownership_qualified=False,exclusive_task_lease_qualified=False,
        allocation_zero_retain_qualified=False,smp_qualified=False,
        cas_interference_recovery_executed=False,poisoned_rollback_executed=False)
    try:
        paths=source_paths();source_ids={str(p.relative_to(ROOT)):identity(p) for p in paths}
        for path in paths:
            target=output/'sources'/path.relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(path.read_bytes())
        report['source_inputs']=source_ids
        report['compiler']=kernel.validate_compiler(args.kernel_compiler_dir.resolve())
        compiler=args.kernel_compiler_dir.resolve()/'compiler-rebuilt-2';compiler_id=identity(compiler)
        tools={name:shutil.which(name) for name in ('cc','ld','objcopy','objdump','qemu-system-x86_64')}
        assert bool(args.qemu_wrapper)==bool(args.qemu_binary),'provide both qualified QEMU paths'
        qemu_inputs={}
        if args.qemu_wrapper:
            wrapper,binary=args.qemu_wrapper.resolve(),args.qemu_binary.resolve()
            assert wrapper.read_bytes()==qualified_qemu.WRAPPER.encode()
            assert identity(binary)['sha256']==qualified_qemu.QEMU_SHA256
            manifest=wrapper.parent/'manifest.json'
            runtime=json.loads(manifest.read_bytes())
            assert runtime['schema']=='heptakernel.qualified-qemu-runtime.v1'
            assert runtime['qemu_sha256']==qualified_qemu.QEMU_SHA256
            assert wrapper.parent/runtime['binary']==binary
            qemu_inputs={name:identity(path) for name,path in
                         (('wrapper',wrapper),('binary',binary),('manifest',manifest))}
            (output/'qualified-qemu-manifest.json').write_bytes(manifest.read_bytes())
            tools['qemu-system-x86_64']=str(wrapper)
            report['qualified_qemu_runtime']=dict(inputs=qemu_inputs,
                full_manifest_checked_by_exact_qualified_wrapper_on_every_execution=True)
        assert all(tools.values()),tools
        report['tools']={name:identity(path) for name,path in tools.items()}
        for name,path in tools.items():run_command(output,'version-'+name,[path,'--version'])
        run_command(output,'atomic-projection-tests',[sys.executable,'-B',STACK_TEST])
        source=SOURCE.read_bytes();native,parsed=compile_module(output/'native',compiler,source)
        report['native_object']=identity(native);report['stack']=stack_bound(parsed,tools['objdump'],source)
        for number,name,expected in CASES:
            directory=output/'guests'/name
            image,binding=link_guest(directory,native,parsed,number,expected,tools)
            row=dict(number=number,name=name,expected_status=expected,binding=binding,machines=[])
            report['cases'].append(row)
            marker=b'WA:REFUSE\n' if expected else b'WA:FAULT\n' if 12<=number<=15 else b'WA:PASS\n'
            for machine in ('pc','q35'):
                observed=guest_run(directory,image,machine,tools['qemu-system-x86_64'],marker)
                row['machines'].append(observed)
                print(json.dumps(dict(case=name,machine=machine,status=observed['status'])),flush=True)
            save(output/'report.json',report)
        for name,changed,number,expected in controls(source):
            directory=output/'controls'/name
            changed_native,changed_parsed=compile_module(directory/'native',compiler,changed)
            assert changed!=source and changed_parsed['sections']['.text']['data']!=parsed['sections']['.text']['data']
            image,binding=link_guest(directory/'guest',changed_native,changed_parsed,number,expected,tools)
            row=dict(name=name,source_sha256=sha(changed),native_object=identity(changed_native),binding=binding,machines=[])
            report['controls'].append(row)
            for machine in ('pc','q35'):
                row['machines'].append(guest_run(directory/'guest',image,machine,
                    tools['qemu-system-x86_64'],b'WA:FAIL\n',control=True))
        assert identity(compiler)==compiler_id
        assert report['compiler']==kernel.validate_compiler(args.kernel_compiler_dir.resolve())
        assert source_ids=={str(p.relative_to(ROOT)):identity(p) for p in paths}
        assert report['tools']=={name:identity(path) for name,path in tools.items()}
        assert qemu_inputs=={name:identity(row['path']) for name,row in qemu_inputs.items()}
        report.update(status='PASS',production_guest_boots=2*len(CASES),control_guest_boots=4,
            completed_production_terminal_calls=2*(len(CASES)+1),physical_workspace_bytes_per_success=1048576,
            successful_mapping_guests=14,exact_hardware_fault_guests=8,
            refused_production_calls=2*(len(CASES)-7+1),native_compiler_invocations=6,
            runtime_qualified=False,isolated_terminal_guest_qualified=True)
    except BaseException as error:
        report['error']=repr(error);raise
    finally:
        report['artifacts']={str(path.relative_to(output)):dict(bytes=path.stat().st_size,sha256=sha(path.read_bytes()))
            for path in sorted(output.rglob('*')) if path.is_file() and path.name!='report.json'}
        save(output/'report.json',report)
    print(json.dumps(dict(status=report['status'],production_guest_boots=report['production_guest_boots'],
                         control_guest_boots=report['control_guest_boots'],stack=report['stack'])),flush=True)

if __name__=='__main__':main()
