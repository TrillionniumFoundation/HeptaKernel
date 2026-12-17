#!/usr/bin/env python3
"""Execute unchanged production guest oracles on a scoped original-object relink."""
import ast,copy,hashlib,json,shutil,struct,subprocess,sys,time
from pathlib import Path
ROOT=Path('/home/qian-qi/heptakernel-284970-build/work97')
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import test_disk_init_loader_alias_retire_refusal as alias_test
import disk_init_boot_observe_runtime_build_support as owner
from hia_object_snapshot import sealed_objects,verify_originals
runtime,support=alias_test.support.runtime,alias_test.support
INPUT=Path(sys.argv[1]).resolve()
RELINK=Path(sys.argv[2]).resolve()
OUT=Path(sys.argv[3]).resolve()
QEMU=Path('/home/qian-qi/heptakernel-284970-build/qemu/runtime/run-qemu')
QEMU_BINARY=Path('/home/qian-qi/heptakernel-284970-build/qemu/runtime/usr/bin/qemu-system-x86_64')
sha=lambda raw:hashlib.sha256(raw).hexdigest()
def source_paths():
    """Freeze static Python imports as well as modules already loaded."""
    paths={Path(__file__).resolve(),runtime.BOOT,runtime.LINKER,
        ROOT/'src/disk_init_boot_observe.hepta',ROOT/'compatibility/disk-init-boot-observe-abi.json'}
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.is_file():paths.add(path)
    pending=list(paths);seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        seen.add(path)
        if path.suffix!='.py':continue
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            else:continue
            for name in names:
                relative=Path(*name.split('.')).with_suffix('.py')
                for parent in (ROOT,ROOT/'tools',ROOT/'tests'):
                    candidate=(parent/relative).resolve()
                    if candidate.is_relative_to(ROOT) and candidate.is_file() and candidate not in paths:
                        paths.add(candidate);pending.append(candidate)
    return sorted(paths)

def original_observer_identity():
    current=Path(alias_test.__file__).read_bytes()
    original=subprocess.check_output(['git','show','06faba1536931a09024b06f12fd4e36473278cce:tests/test_disk_init_loader_alias_retire_refusal.py'],cwd=ROOT)
    def observe(raw):
        nodes=[n for n in ast.parse(raw).body if isinstance(n,ast.FunctionDef) and n.name=='observe']
        assert len(nodes)==1
        return ast.dump(nodes[0],include_attributes=False)
    assert observe(original)==observe(current)
    support_raw=Path(support.__file__).read_bytes()
    assert support_raw==subprocess.check_output(['git','show','06faba1536931a09024b06f12fd4e36473278cce:tests/disk_init_runtime_support.py'],cwd=ROOT)
    return dict(alias_observer_ast_sha256=sha(observe(current).encode()),
        unchanged_production_oracle=True,runtime_support_sha256=sha(support_raw),
        source_commit='06faba1536931a09024b06f12fd4e36473278cce')
def bind_native_objects(paths,digests,loaded):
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
    return dict(images=bound)
def bind_uniform_native_relocation(original,loaded_binding,actual_metadata,case):
    """Rebind shifted native addresses while preserving every original byte."""
    old_rows=original['executable']['executable_binding']['images'][0]['native']
    new_rows=loaded_binding['images'][0]['native']
    assert len(old_rows)==len(new_rows)==97
    delta=new_rows[0]['text_base']-old_rows[0]['text_base']
    assert delta==(96 if case['calls']==2 else 0)
    for old,new in zip(old_rows,new_rows,strict=True):
        normalized=copy.deepcopy(new)
        normalized['text_base']-=delta
        normalized['exports']={name:address-delta for name,address in normalized['exports'].items()}
        for relocation in normalized['relocations']:relocation['address']-=delta
        assert normalized==old
    normalized=copy.deepcopy(actual_metadata)
    rows=[*normalized['callers'].values(),*normalized['providers'].values(),normalized['ordinary_tail_binding']]
    for row in rows:
        row['text_base']-=delta
        row['exports']={name:address-delta for name,address in row['exports'].items()}
        for relocation in row.get('relocations',[]):relocation['address']-=delta
    assert normalized==original['bootcall_metadata_inventory']
    return dict(native_text_address_delta=delta,all_97_original_loaded_text_bytes_unchanged=True,
        every_native_symbol_and_relocation_address_rebound=True,
        complete_metadata_records_and_all_nonaddress_fields_unchanged=True,
        native_relocation_displacements_unchanged=True)
def run():
    OUT.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.observe97-original-production-guest-unit.v1',status='FAIL',
        driver_revision=3,source_inventory_includes_transitive_static_imports=True,
        full_source_native_build_executed=False,full_runtime_qualified=False,full_linux_acceptance='HOLD',
        guest_executions=0,variants={},results=[],structural_inventory=runtime.identity(INPUT),
        original_relink_receipt=runtime.identity(RELINK))
    def save():(OUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    commands=[]
    def command(directory,name,args,**kwargs):
        result=subprocess.run([str(x) for x in args],capture_output=True,timeout=90,**kwargs)
        (directory/(name+'.stdout')).write_bytes(result.stdout)
        (directory/(name+'.stderr')).write_bytes(result.stderr)
        commands.append(dict(name=name,command=[str(x) for x in args],exit_code=result.returncode))
        assert result.returncode==0,(name,result.returncode,result.stderr.decode(errors='replace'))
        return result.stdout
    try:
        assert runtime.identity(QEMU_BINARY)['sha256']==alias_test.QEMU_SHA256
        before={str(p):runtime.identity(p) for p in source_paths()}
        original=json.loads(RELINK.read_bytes());assert original['status']=='PASS'
        assert not original['full_source_native_build_executed'] and not original['full_runtime_qualified']
        built=json.loads(INPUT.read_bytes());paths,digests=built['object_paths'],built['object_sha256']
        assert len(paths)==len(digests)==97
        original['native']=built
        source=runtime.BOOT.read_bytes()
        assert source.count(alias_test.ARGUMENTS)==source.count(alias_test.GUARD)==1
        report.update(source_inputs=before,native_object_count=97,native_object_sha256=digests,
            production_oracles=original_observer_identity(),
            tools={name:runtime.identity(shutil.which(name)) for name in ('cc','ld','nm','objcopy','as','mke2fs','debugfs','e2fsck')},
            qemu=runtime.identity(QEMU),qemu_binary=runtime.identity(QEMU_BINARY));save()
        for name,case in alias_test.CASES.items():
            directory=OUT/name;directory.mkdir()
            if case['request_delta']:
                replacement=alias_test.ARGUMENTS.replace(b'paging_request(%rip)',b'paging_request+1(%rip)')
                altered=source.replace(alias_test.ARGUMENTS,replacement)
                assert altered!=source and altered.replace(replacement,alias_test.ARGUMENTS)==source
            else:
                replacement=alias_test.GUARD+alias_test.REPLAY
                altered=source.replace(alias_test.GUARD,replacement)
                assert altered!=source and altered.replace(replacement,alias_test.GUARD)==source
            caller=directory/'caller.S';caller.write_bytes(altered)
            obj=directory/'caller.o';linked=directory/'guest.elf';image=directory/'guest32.elf'
            command(directory,'assemble',['cc','-m64','-c','-nostdlib','-fno-pie',caller,'-o',obj])
            observer=runtime.identity(obj)
            with sealed_objects([obj],[observer['sha256']]) as a,sealed_objects(paths,digests) as native_objects:
                command(directory,'link',['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000',
                    '-T',runtime.LINKER,'-o',linked,*a['paths'],*native_objects['paths']],
                    pass_fds=a['descriptors']+native_objects['descriptors'])
                verify_originals([obj],a['payloads']);verify_originals(paths,native_objects['payloads'])
                seals=dict(objects=97,object_sha256=digests,seals=native_objects['seals'],observer_seals=a['seals'])
            assert not command(directory,'undefined',['nm','-u',linked]).strip()
            command(directory,'convert',['objcopy','-O','elf32-i386',linked,image])
            parsed=[runtime.elf(p.read_bytes()) for p in (linked,image)]
            text_binding=bind_native_objects(paths,digests,parsed)
            executable=dict(linked=runtime.identity(linked),image=runtime.identity(image),
                sealed_inputs=seals,executable_binding=text_binding)
            physical=runtime.physical_binding(linked)
            binding=alias_test.bind_variant(original,executable,physical,case)
            metadata=[owner.bootcall_support.bind_inventory(p,owner.metadata_inventory(built)) for p in parsed]
            assert metadata[0]==metadata[1]
            relocation_binding=bind_uniform_native_relocation(original,text_binding,metadata[0],case)
            try:runtime.loader_alias_retire_binding(linked,image,physical['symbols'])
            except AssertionError:standard_refused=True
            else:raise AssertionError('changed provider caller incorrectly accepted as normal runtime')
            boot_proof=runtime.boot_stack.prove(executable,physical['symbols'],expected_stop_kind='hia-stop-start-v1')
            assert boot_proof['status']=='PASS' and boot_proof['native_regions']==97
            row=dict(variant=name,test_only_caller_variant=True,standard_caller_binding_claimed=False,
                standard_caller_binding_correctly_refused=standard_refused,executable=executable,
                physical_binding=physical,argument_binding=binding,boot_stack_proof=boot_proof,
                bootcall_metadata_inventory=metadata[0],native_relocation_binding=relocation_binding,
                caller_source=runtime.identity(caller))
            report['variants'][name]=row
            (directory/'variant.json').write_text(json.dumps(row,indent=2,sort_keys=True)+'\n');save()
        frozen=time.monotonic_ns()
        program=support.user_program(OUT/'alias-program',frozen,'a')
        fixture=support.make_disk(OUT/'alias-disk',program,1024,frozen)
        report.update(all_images_frozen_monotonic_ns=frozen,fixture_created_after_all_images_frozen=True,
            alias_program=program,alias_fixture=fixture);save()
        for name,candidate in report['variants'].items():
            for board in ('pc','q35'):
                directory=OUT/(name+'-'+board);directory.mkdir()
                row=dict(variant=name,board=board,status='FAIL');report['results'].append(row);save()
                disk_before=Path(fixture['image']).read_bytes()
                machine=support.run_machine(directory,board,64,QEMU,candidate,fixture,readonly=True)
                report['guest_executions']+=1;row['machine']=machine;save()
                row['observations']=alias_test.observe(directory,candidate,fixture,machine,alias_test.CASES[name])
                assert Path(fixture['image']).read_bytes()==disk_before
                row.update(status='PASS',disk_unchanged=True)
                (directory/'observations.json').write_text(json.dumps(row['observations'],indent=2,sort_keys=True)+'\n');save()
                print(json.dumps(dict(status='PASS',case=name,board=board,guest=report['guest_executions'])),flush=True)
        for index,board in enumerate(('pc','q35')):
            directory=OUT/('positive-'+board);directory.mkdir()
            program=support.user_program(directory/'program',frozen,'a' if index==0 else 'b')
            fixture=support.make_disk(directory/'disk',program,1024 if index==0 else 4096,frozen)
            row=dict(variant='positive',board=board,status='FAIL',fixture=fixture)
            report['results'].append(row);save()
            disk_before=Path(fixture['image']).read_bytes()
            machine=support.run_machine(directory,board,64,QEMU,original,fixture)
            report['guest_executions']+=1;row['machine']=machine;save()
            row['observations']=support.observe(directory,original,fixture,machine,'positive')
            assert Path(fixture['image']).read_bytes()==disk_before
            row.update(status='PASS',disk_unchanged=True);save()
            print(json.dumps(dict(status='PASS',case='positive',board=board,guest=report['guest_executions'])),flush=True)
        assert len(report['results'])==report['guest_executions']==6
        assert all(row['status']=='PASS' for row in report['results'])
        assert before=={str(p):runtime.identity(p) for p in source_paths()}
        assert runtime.identity(INPUT)==report['structural_inventory']
        assert runtime.identity(RELINK)==report['original_relink_receipt']
        assert all(sha(Path(p).read_bytes())==digest for p,digest in zip(paths,digests,strict=True))
        assert report['production_oracles']==original_observer_identity()
        for name,candidate in report['variants'].items():
            assert alias_test.bind_variant(original,candidate['executable'],candidate['physical_binding'],alias_test.CASES[name])==candidate['argument_binding']
            for field in ('linked','image'):
                identity=candidate['executable'][field];assert runtime.identity(identity['path'])==identity
        report.update(status='PASS',actual_alias_refusal_guests=4,actual_positive_guests=2,
            native_alias_statuses_exercised=[0,6,17],all_seven_production_publications_executed=True,
            original_observer_oracles_unchanged=True,all_loaded_sources_and_native_objects_reread=True,
            artifact_manifest=alias_test.artifact_manifest(OUT))
    except BaseException as error:report['error']=repr(error);raise
    finally:report['commands']=commands;save()
    print(json.dumps({k:report[k] for k in ('status','guest_executions','actual_alias_refusal_guests',
        'actual_positive_guests','full_source_native_build_executed','full_runtime_qualified')}))
if __name__=='__main__':run()
