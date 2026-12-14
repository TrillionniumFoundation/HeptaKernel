#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Qualify explicit multi-object bootcall composition without executing an image."""
from __future__ import annotations
import argparse,copy,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Bootcall image composition qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_activation_start_runtime_build_support as owner
from test_disk_init_activation_start_runtime_binding import activation_start_layer
composition=owner.composition
PEER=ROOT/'tests/fixtures/disk_init_bootcall_composition_peer.hepta'
PEER_EXPORT='bootcall_composition_peer'
PEER_IMPORTS={}
PEER_EXPORTS={PEER_EXPORT:([1],1,8,0)}

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError,struct.error) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed composition accepted',name))

def section_header(raw,index):
    if raw[4]==2:
        at=struct.unpack_from('<Q',raw,40)[0];stride=struct.unpack_from('<H',raw,58)[0]
        assert stride==64
    else:
        assert raw[4]==1
        at=struct.unpack_from('<I',raw,32)[0];stride=struct.unpack_from('<H',raw,46)[0]
        assert stride==40
    return at+index*stride

def metadata_payload(raw,payload):
    """Relocate only non-allocated metadata; preserve every native text byte."""
    section=composition._metadata_section(raw);result=bytearray(raw)
    header=section_header(raw,section['index'])
    offset=(len(result)+7)//8*8;result.extend(bytes(offset-len(result)));result.extend(payload)
    if section['bits']==64:struct.pack_into('<QQ',result,header+24,offset,len(payload))
    else:struct.pack_into('<II',result,header+16,offset,len(payload))
    return result

def symbol_field(raw,parsed,name,field):
    table=parsed['sections']['.symtab']
    strings=next(row for row in parsed['sections'].values() if row['index']==table['link'])['data']
    for offset in range(0,table['size'],table['stride']):
        at=table['offset']+offset;name_at=struct.unpack_from('<I',raw,at)[0]
        if strings[name_at:].split(b'\0',1)[0].decode()==name:
            fields=({'info':4,'other':5,'section':6,'value':8,'size':16}
                if parsed['bits']==64 else {'info':12,'other':13,'section':14,'value':4,'size':8})
            return at+fields[field]
    raise AssertionError(('missing symbol',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-bootcall-image-binding-test.v1',status='FAIL',
        output=str(out),runtime_report=owner.identity(args.runtime_report.resolve()),
        original_privileged_terminal_executions=0,native_executions=0,qemu_boots=0,
        runtime_qualified=False,mixed_profile_native_gate_claimed=False,full_linux_acceptance='HOLD')
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        current=built['native'];layer=activation_start_layer(current);owner.verify_build(layer)
        part=layer['activation_start'];compiler=part['compiler']
        source=PEER.read_bytes();source_id=owner.identity(PEER)
        peer_raw,peer=owner.component._compile_twice(out/'peer',compiler['path'],source,name='composition-peer')
        peer_contract=owner.component.contract.inspect_object(peer_raw,imports=PEER_IMPORTS,exports=PEER_EXPORTS)
        assert len(peer_contract['records'])==1 and not peer_contract['relocations']
        peer_spec=composition.specification(peer['path'],peer['object_sha256'],imports=PEER_IMPORTS,exports=PEER_EXPORTS)
        original_context=current['bootcall_image_inventory'];composition.verify_inventory(original_context)
        assert original_context['native_objects']==[dict(path=p,object_sha256=h) for p,h in
            zip(current['object_paths'],current['object_sha256'],strict=True)]
        paths=current['object_paths']+[peer['path']];hashes=current['object_sha256']+[peer['object_sha256']]
        context=composition.inventory(paths,hashes,original_context['bootcall_objects']+[peer_spec])
        assert len(context['bootcall_objects'])>=2 and len(paths)==current['linked_object_count']+1
        observer=built['executable']['observer'];linker=built['executable']['linker']
        assert owner.identity(observer['path'])==observer and owner.identity(linker['path'])==linker
        linked,image=out/'composition.elf',out/'composition32.elf'
        with owner.sealed_objects([observer['path']],[observer['sha256']]) as boot, owner.sealed_objects(paths,hashes) as objects:
            owner._run(out,'link',[current['tools']['ld']['path'],'-nostdlib','-z','noexecstack',
                '-z','max-page-size=0x1000','-T',linker['path'],'-o',linked,*boot['paths'],*objects['paths']],
                pass_fds=boot['descriptors']+objects['descriptors'])
            owner.verify_originals([observer['path']],boot['payloads']);owner.verify_originals(paths,objects['payloads'])
            sealing=dict(objects=len(paths),object_sha256=objects['sha256'],
                seals=objects['seals'],observer_seals=boot['seals'])
        assert not owner._run(out,'undefined',[current['tools']['nm']['path'],'-u',linked]).strip()
        owner._run(out,'convert',[current['tools']['objcopy']['path'],'-O','elf32-i386',linked,image])
        proof=owner.linked_binding(layer,linked,image,bootcall_objects=context)
        assert proof['explicit_image_native_object_count']==len(paths)
        assert proof['explicit_image_bootcall_object_count']==len(context['bootcall_objects'])
        assert proof['activation_start_ordinary_graphs_added']==0
        assert proof['activation_start_mixed_profile_native_gate_claimed'] is False
        assert proof['total_native_object_count']==91
        assert owner.identity(observer['path'])==observer and owner.identity(linker['path'])==linker
        controls=[]
        reject('implicit-extra-bootcall-object',lambda:owner.linked_binding(layer,linked,image),controls)
        reject('unchanged-strict-single-object-observer',lambda:owner.component.contract.linked_binding(
            Path(part['caller']['path']).read_bytes(),linked,
            imports=owner.component.IMPORTS,exports=owner.component.EXPORTS),controls)
        extra_path=out/'unlisted-peer.o';extra_path.write_bytes(peer_raw)
        extra_spec=composition.specification(extra_path,peer['object_sha256'],imports=PEER_IMPORTS,exports=PEER_EXPORTS)
        for label,change in (
            ('omit-first-bootcall-object',lambda value:value['bootcall_objects'].pop(0)),
            ('omit-last-bootcall-object',lambda value:value['bootcall_objects'].pop()),
            ('extra-declared-object',lambda value:value['bootcall_objects'].append(extra_spec)),
            ('reverse-declared-order',lambda value:value['bootcall_objects'].reverse()),
            ('duplicate-declared-object',lambda value:value['bootcall_objects'].append(copy.deepcopy(value['bootcall_objects'][0]))),
            ('reverse-native-order',lambda value:value['native_objects'].reverse()),
            ('duplicate-native-object',lambda value:value['native_objects'].append(copy.deepcopy(value['native_objects'][-1]))),
            ('omit-native-peer',lambda value:value['native_objects'].pop()),
            ('wrong-native-hash',lambda value:value['native_objects'][-1].update(object_sha256='0'*64)),
            ('wrong-declared-hash',lambda value:value['bootcall_objects'][-1].update(object_sha256='0'*64)),
            ('wrong-peer-parameters',lambda value:value['bootcall_objects'][-1]['exports'][PEER_EXPORT].__setitem__(0,[10])),
            ('wrong-peer-result',lambda value:value['bootcall_objects'][-1]['exports'][PEER_EXPORT].__setitem__(1,2)),
            ('wrong-peer-effects',lambda value:value['bootcall_objects'][-1]['exports'][PEER_EXPORT].__setitem__(2,24)),
            ('wrong-peer-call-count',lambda value:value['bootcall_objects'][-1]['exports'][PEER_EXPORT].__setitem__(3,1)),
            ('omit-activation-import',lambda value:value['bootcall_objects'][0]['imports'].pop(owner.component.IDT)),
            ('extra-inventory-key',lambda value:value.update(automatic_admission=True))):
            changed=copy.deepcopy(context);change(changed)
            reject(label,lambda:composition.verify_inventory(changed),controls)
        documents=[owner.object_elf(Path(row['path']).read_bytes())['sections']['.hia.babi']['data']
            for row in context['bootcall_objects']]
        expected=b''.join(documents)
        for path in (linked,image):
            raw=path.read_bytes();parsed=owner.image_elf(raw);bits=parsed['bits']
            section=composition._metadata_section(raw);assert section['data']==expected and section['address']==0
            first_changed=bytearray(expected);first_changed[0]^=1
            payloads=[
                ('extra-metadata',expected+documents[-1]),
                ('missing-metadata',b''.join(documents[:-1])),
                ('reordered-metadata',b''.join(reversed(documents))),
                ('duplicate-metadata',b''.join(documents[:-1])+documents[0]),
                ('inter-document-gap',documents[0]+bytes(8)+b''.join(documents[1:])),
                ('truncated-metadata',expected[:-1]),
                ('changed-magic',bytes(first_changed))]
            for label,payload in payloads:
                changed=metadata_payload(raw,payload);target=out/(str(bits)+'-'+label+'.elf');target.write_bytes(changed)
                assert owner.image_elf(changed)['sections']['.text']['data']==parsed['sections']['.text']['data']
                reject(str(bits)+'-'+label,lambda:composition.linked_binding(context,target,image_parser=owner.image_elf),controls)
            header=section_header(raw,section['index'])
            fields=({'type':(4,'I',8),'flags':(8,'Q',2),'address':(16,'Q',8),
                'offset':(24,'Q',section['offset']+1),'size':(32,'Q',section['size']-1),
                'alignment':(48,'Q',16)} if bits==64 else
                {'type':(4,'I',8),'flags':(8,'I',2),'address':(12,'I',8),
                 'offset':(16,'I',section['offset']+1),'size':(20,'I',section['size']-1),
                 'alignment':(32,'I',16)})
            for label,(offset,fmt,value) in fields.items():
                changed=bytearray(raw);struct.pack_into('<'+fmt,changed,header+offset,value)
                target=out/(str(bits)+'-section-'+label+'.elf');target.write_bytes(changed)
                reject(str(bits)+'-section-'+label,lambda:composition.linked_binding(context,target,image_parser=owner.image_elf),controls)
            for field in ('info','other','section','value','size'):
                changed=bytearray(raw);changed[symbol_field(raw,parsed,PEER_EXPORT,field)]^=1
                target=out/(str(bits)+'-peer-symbol-'+field+'.elf');target.write_bytes(changed)
                reject(str(bits)+'-peer-symbol-'+field,lambda:composition.linked_binding(context,target,image_parser=owner.image_elf),controls)
            text=parsed['sections']['.text'];peer_address=parsed['symbols'][PEER_EXPORT]['value']
            changed=bytearray(raw);changed[text['offset']+peer_address-text['address']]^=1
            target=out/(str(bits)+'-peer-text.elf');target.write_bytes(changed)
            reject(str(bits)+'-peer-text',lambda:composition.linked_binding(context,target,image_parser=owner.image_elf),controls)
        assert len(controls)==56
        owner.component._verify_native(peer,compiler,source)
        assert owner.component.contract.inspect_object(Path(peer['path']).read_bytes(),
            imports=PEER_IMPORTS,exports=PEER_EXPORTS)==peer_contract
        assert owner.identity(PEER)==source_id
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        assert owner.linked_binding(layer,linked,image,bootcall_objects=context)==proof
        for key in ('ld','nm','objcopy'):assert owner.identity(current['tools'][key]['path'])==current['tools'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',source=source_id,peer_native=peer,peer_contract=peer_contract,
            runtime_native_objects=current['linked_object_count'],
            validation_image_native_objects=len(paths),bootcall_objects=len(context['bootcall_objects']),
            peer_is_validation_only=True,images=[owner.identity(linked),owner.identity(image)],
            sealed_inputs=sealing,inventory=context,linked_binding=proof,
            strict_single_object_observer_unchanged=True,implicit_extra_object_admission=False,
            all_original_runtime_objects_preserved=True,source_native_metadata_and_text_reread=True,
            rejected_controls=len(controls),controls=controls,
            native_bootcall_compiler=compiler,empty_PATH_identical_peer_compiles=2,
            image_loaded_on_host=False,guest_execution_qualified=False,
            source_input=owner.identity(Path(__file__).resolve()),artifact_manifest=runtime.artifact_manifest(out))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','runtime_native_objects','validation_image_native_objects','bootcall_objects','rejected_controls','qemu_boots')}))
if __name__=='__main__':main()
