#!/usr/bin/env python3
"""Inspect a real 97-object relink; this is not a complete source build."""
import hashlib,json,struct,subprocess,sys
from collections import Counter
from pathlib import Path
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work97')
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
from hia_object_snapshot import sealed_objects,verify_originals
import disk_init_boot_observe_runtime_build_support as owner
OUT=Path(sys.argv[2]).resolve()
INPUT=Path(sys.argv[1]).resolve()
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def run():
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.observe97-original-object-boot-relink-observation.v1',
        status='FAIL',full_source_native_build_executed=False,full_runtime_qualified=False,
        native_function_executions=0,guest_executions=0,privileged_host_executions=0)
    def save(): (OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    commands=[]
    def command(name,argv,**kwargs):
        result=subprocess.run([str(a) for a in argv],capture_output=True,timeout=90,**kwargs)
        (OUT/(name+'.stdout')).write_bytes(result.stdout)
        (OUT/(name+'.stderr')).write_bytes(result.stderr)
        commands.append(dict(name=name,argv=[str(a) for a in argv],exit_code=result.returncode))
        assert result.returncode==0,(name,result.returncode,result.stderr.decode(errors='replace'))
        return result.stdout
    try:
        tracked={runtime.BOOT,runtime.LINKER,ROOT/'src/disk_init_boot_observe.hepta',
            ROOT/'compatibility/disk-init-boot-observe-abi.json',Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.is_file():tracked.add(path)
        source_before={str(path):runtime.identity(path) for path in sorted(tracked)}
        built=json.loads(INPUT.read_bytes());paths=built['object_paths'];digests=built['object_sha256']
        assert len(paths)==len(digests)==97 and len(set(paths))==97
        boot=OUT/'boot.o';linked=OUT/'guest.elf';image=OUT/'guest32.elf'
        command('assemble',['cc','-m64','-c','-nostdlib','-fno-pie',runtime.BOOT,'-o',boot])
        observer=runtime.identity(boot)
        with sealed_objects([boot],[observer['sha256']]) as a,sealed_objects(paths,digests) as b:
            command('link',['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                '-T',runtime.LINKER,'-o',linked,*a['paths'],*b['paths']],
                pass_fds=a['descriptors']+b['descriptors'])
            verify_originals([boot],a['payloads']);verify_originals(paths,b['payloads'])
            seals=dict(native=b['seals'],assembly=a['seals'],native_objects=97)
        assert not command('undefined',['nm','-u',linked]).strip()
        command('convert',['objcopy','-O','elf32-i386',linked,image])
        loaded=[runtime.elf(p.read_bytes()) for p in (linked,image)]
        bound=[]
        for final in loaded:
            rows=[]
            for path,digest in zip(paths,digests,strict=True):
                raw=Path(path).read_bytes();assert sha(raw)==digest
                original=runtime.elf(raw);text=original['sections']['.text']
                exports={n:s for n,s in original['symbols'].items() if s['info']==18 and s['section']==text['index']}
                assert exports
                bases={final['symbols'][n]['value']-s['value'] for n,s in exports.items()}
                assert len(bases)==1
                base=bases.pop();wanted=bytearray(text['data']);relocations=[]
                for section in original['sections'].values():
                    if section['type'] not in (4,9) or not section['size']:continue
                    assert section['type']==4 and section['info']==text['index'] and section['stride']==24
                    symbols=next(s for s in original['sections'].values() if s['index']==section['link'])
                    names=next(s for s in original['sections'].values() if s['index']==symbols['link'])['data']
                    for at in range(0,section['size'],24):
                        offset,info,addend=struct.unpack_from('<QQq',section['data'],at)
                        assert info&0xffffffff==4 and addend==-4 and wanted[offset-1]==0xe8
                        symbol=struct.unpack_from('<IBBHQQ',symbols['data'],(info>>32)*symbols['stride'])
                        target=names[symbol[0]:].split(b'\0',1)[0].decode()
                        assert symbol[3]==0 and target in final['symbols']
                        destination=final['symbols'][target]['value']
                        displacement=destination+addend-base-offset
                        assert -(1<<31)<=displacement<(1<<31) and wanted[offset:offset+4]==bytes(4)
                        struct.pack_into('<i',wanted,offset,displacement)
                        relocations.append(dict(offset=offset,target=target,address=destination,displacement=displacement))
                for name,original_symbol in exports.items():
                    after=final['symbols'][name]
                    assert (after['info'],after['other'],after['size'])==(original_symbol['info'],original_symbol['other'],original_symbol['size'])
                    assert after['section']==final['sections']['.text']['index']
                section=final['sections']['.text'];at=base-section['address']
                assert 0<=at and at+len(wanted)<=len(section['data']) and section['data'][at:at+len(wanted)]==wanted
                rows.append(dict(path=path,object_sha256=digest,text_base=base,text_bytes=len(wanted),
                    original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
                    exports={n:final['symbols'][n]['value'] for n in exports},relocations=relocations))
            bound.append(dict(bits=final['bits'],native=rows))
        assert bound[0]['native']==bound[1]['native']
        report.update(commands=commands,sealed_inputs=seals,structural_inventory=runtime.identity(INPUT),
            source_files={str(p.relative_to(ROOT)):runtime.identity(p) for p in
                (runtime.BOOT,runtime.LINKER,ROOT/'tools/build_disk_init_runtime.py')})
        executable=dict(linked=runtime.identity(linked),image=runtime.identity(image),
            executable_binding=dict(images=bound))
        physical=runtime.physical_binding(linked);symbols=physical['symbols']
        boot_physical=runtime.physical_binding(image)
        # The ELF32 container projects an absolute 64-bit assembly constant.
        # Every physical range and every addressable control/root symbol must
        # still be equal; only this exact SHN_ABS value has a 32-bit symtab form.
        wide=physical['symbols']['HIGH_ALIAS']
        assert wide==0xffff800000000000 and boot_physical['symbols']['HIGH_ALIAS']==wide&0xffffffff
        assert loaded[0]['symbols']['HIGH_ALIAS']['section']==loaded[1]['symbols']['HIGH_ALIAS']['section']==0xfff1
        normalized=json.loads(json.dumps(boot_physical));normalized['symbols']['HIGH_ALIAS']=wide
        assert normalized==physical
        report['elf32_absolute_symbol_projection']=dict(symbol='HIGH_ALIAS',linked_value=wide,container_value=wide&0xffffffff)
        calls=runtime.call_binding(linked,image,symbols);assert len(calls)==36
        multiplicities=Counter(row['target_symbol'] for row in calls.values())
        assert multiplicities==Counter(runtime.CALLS.values()) and len(multiplicities)==27
        assert multiplicities[runtime.native.EXPORTS['boot_observe']]==7
        assert multiplicities[runtime.native.EXPORTS['boot_progress']]==4
        observation=runtime.boot_observe_binding(linked,image,symbols)
        memory=runtime.memory_admit_binding(linked,image,symbols)
        memory_start=runtime.memory_start_binding(linked,image,symbols)
        timer=runtime.timer_binding(linked,image,symbols)
        retirement=runtime.loader_alias_retire_binding(linked,image,symbols)
        progress=runtime.boot_progress_binding(linked,image,symbols)
        activation=runtime.activation_start_binding(linked,image,symbols)
        paging_activation=runtime.paging_activate_binding(linked,image,symbols)
        paging=runtime.paging_binding(linked,image,symbols)
        pic=runtime.pic_binding(linked,image,symbols)
        pages=runtime.pages_start_alias_binding(linked,image,symbols)
        storage=runtime.storage_prepare_binding(linked,image,symbols)
        policy=runtime.boot_policy_binding(linked,image,symbols)
        metadata=[owner.bootcall_support.bind_inventory(p,owner.metadata_inventory(built)) for p in loaded]
        assert metadata[0]==metadata[1]
        report.update(executable=executable,physical_binding=physical,native_call_binding=calls,
            native_activation_start_binding=activation,native_boot_policy_binding=policy,
            native_paging_activate_binding=paging_activation,native_paging_binding=paging,
            native_pic_mask_binding=pic,native_pages_start_alias_binding=pages,
            native_storage_prepare_binding=storage,native_boot_observe_binding=observation,
            native_memory_admit_binding=memory,native_memory_start_binding=memory_start,
            native_timer_binding=timer,native_loader_alias_retire_binding=retirement,
            native_boot_progress_binding=progress,actual_call_multiplicities=dict(multiplicities),
            bootcall_metadata_inventory=metadata[0]);save()
        boot_proof=runtime.boot_stack.prove(executable,symbols,expected_stop_kind='hia-stop-start-v1')
        fault_proof=runtime.fault_stack.prove(executable,physical,expected_capture_kind='hia-fault-publish-v1',
            expected_stop_kind='hia-stop-start-v1')
        syscall_proof=runtime.syscall_exit_stack.prove(executable,physical,
            expected_exit_kind='hia-exit-publish-v1',expected_callback_kind='hia-callback-observe-v1',
            expected_finish_kind='hia-callback-finish-v1',expected_stop_kind='hia-stop-start-v1')
        assert source_before=={str(path):runtime.identity(path) for path in sorted(tracked)}
        report.update(boot_stack_proof=boot_proof,fault_stack_proof=fault_proof,
            syscall_exit_stack_proof=syscall_proof,executed_source_inputs=source_before,status='PASS')
    except BaseException as error:
        report['error']=repr(error);raise
    finally:report['commands']=commands;save()
    print(json.dumps({k:report[k] for k in ('status','full_source_native_build_executed',
        'full_runtime_qualified','native_function_executions','guest_executions')}))
    print(json.dumps({n:{k:report[n][k] for k in ('native_regions','maximum_stack_bytes','required_stack_bytes')}
        for n in ('boot_stack_proof','fault_stack_proof','syscall_exit_stack_proof')}))
if __name__=='__main__':run()
