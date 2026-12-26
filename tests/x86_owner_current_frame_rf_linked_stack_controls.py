#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Refuse seven complete copied RF owner images with qualified provenance."""
from __future__ import annotations
import argparse
import copy
import importlib.util
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Linked owner controls require assertions')


def load(path):
    spec=importlib.util.spec_from_file_location('_owner_linked_controls_checker',path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--build-report',type=Path,required=True)
    p.add_argument('--rf-provider-report',type=Path,required=True)
    p.add_argument('--checker',type=Path,required=True)
    p.add_argument('--inspector',type=Path,required=True)
    p.add_argument('--checker-root',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    checker=load(args.checker)
    require=checker.require
    args.output.mkdir(parents=True,exist_ok=False)
    baseline=checker.prove(args.build_report,args.checker_root,args.inspector,args.rf_provider_report)
    (args.output/'baseline.json').write_text(json.dumps(baseline,indent=2,sort_keys=True)+'\n')
    original=json.loads(args.build_report.read_bytes())
    original_inputs={**baseline['inputs'],str(Path(__file__).resolve()):checker.identity(__file__)}
    inspector=checker.module_at('_owner_linked_control_inspector',args.inspector)
    base=inspector.load_base(args.checker_root)
    images={key:base.elf(checker.read(original[key])) for key in ('guest','image')}
    observer=base.elf(checker.read(original['observer']))
    symbols={n:r['value'] for n,r in images['guest']['symbols'].items()}
    source_code=observer['sections']['.text.boot']
    source_base=images['guest']['sections']['.text']['address']
    records=[]

    def patch_file(row,offset,old,new,patches):
        path=Path(row['path'])
        raw=path.read_bytes()
        require(len(old)==len(new) and raw[offset:offset+len(old)]==old,'control anchor changed')
        path.write_bytes(raw[:offset]+new+raw[offset+len(old):])
        patches.append(dict(path=str(path),file_offset=offset,old_hex=old.hex(),new_hex=new.hex()))
        row.update(checker.identity(path))

    def image_patch(report,address,old,new,patches,keys=('guest','image')):
        for key in keys:
            text=images[key]['sections']['.text']
            offset=text['offset']+address-text['address']
            patch_file(report[key],offset,old,new,patches)

    def observer_patch(report,address,old,new,patches):
        patch_file(report['observer'],source_code['offset']+address-source_base,old,new,patches)

    def relocation_at(offset):
        rel=observer['sections']['.rela.text.boot']
        found=[]
        for at in range(0,rel['size'],24):
            row=struct.unpack_from('<QQq',rel['data'],at)
            if row[0]==offset:
                found.append((rel['offset']+at,row))
        require(len(found)==1,'relocation control anchor is not unique')
        return found[0]

    table=observer['sections']['.symtab']
    indexed={r['index']:r for r in observer['sections'].values()}
    strings=indexed[table['link']]['data']
    names={}
    for at in range(0,table['size'],24):
        n,*_=struct.unpack_from('<IBBHQQ',table['data'],at)
        name=strings[n:].split(b'\0',1)[0].decode()
        if name:
            names[name]=at//24

    def mutate(name,report,patches):
        if name=='elf32-complete-byte-binding':
            image_patch(report,symbols['_start']+1,b'\xfc',b'\x90',patches,('image',))
        elif name=='elf32-physical-load-binding':
            raw=Path(report['image']['path']).read_bytes()
            phoff=struct.unpack_from('<I',raw,28)[0]
            old=raw[phoff+12:phoff+16]
            patch_file(report['image'],phoff+12,old,struct.pack('<I',int.from_bytes(old,'little')+4096),patches)
        elif name=='exact-stack32-establishment':
            address=symbols['protected32']+11
            old=struct.pack('<I',symbols['stack32_top'])
            image_patch(report,address,old,struct.pack('<I',symbols['stack32_top']+16),patches)
            at,row=relocation_at(address-source_base)
            patch_file(report['observer'],at,struct.pack('<QQq',*row),
                       struct.pack('<QQq',row[0],row[1],row[2]+16),patches)
        elif name=='actual-callback-push':
            address=symbols['irq_dispatch']
            image_patch(report,address,b'\x55',b'\x90',patches)
            observer_patch(report,address,b'\x55',b'\x90',patches)
        elif name=='actual-eoi-call-target':
            call=original['binding']['calls']['eoi']
            old=bytes.fromhex(call['hex'])
            new=b'\xe8'+struct.pack('<i',symbols['f3']-call['address']-5)
            image_patch(report,call['address'],old,new,patches)
            at,row=relocation_at(call['address']+1-source_base)
            require(row[1]>>32==names['f4'] and row[1]&0xffffffff==4,'EOI relocation target differs')
            patch_file(report['observer'],at,struct.pack('<QQq',*row),
                struct.pack('<QQq',row[0],(names['f3']<<32)|4,row[2]),patches)
        elif name=='complete-provider-inventory':
            del report['providers']['irq']
            patches.append(dict(report_change='remove providers.irq'))
        elif name=='actual-callback-pop':
            start,end=symbols['irq_dispatch'],symbols['owner_lease_quarantine']
            raw=checker.bytes_at(images['guest'],start,end-start)
            require(raw.count(bytes.fromhex('415d415c5dc3'))==1,'callback return anchor differs')
            address=start+raw.index(bytes.fromhex('415d415c5dc3'))
            image_patch(report,address,b'\x41\x5d',b'\x90\x90',patches)
            observer_patch(report,address,b'\x41\x5d',b'\x90\x90',patches)
        else:
            raise ValueError('unknown mutation')

    expected={
        'elf32-complete-byte-binding':'ELF32/ELF64 allocated bytes differ',
        'elf32-physical-load-binding':'load address range differs',
        'exact-stack32-establishment':'32-bit bootstrap prefix differs',
        'actual-callback-push':'unaligned caller CALL',
        'actual-eoi-call-target':'callback native call inventory differs',
        'complete-provider-inventory':'provider inventory differs',
        'actual-callback-pop':'caller POP does not restore matching saved register'}
    for name,error in expected.items():
        directory=args.output/name
        directory.mkdir()
        report=copy.deepcopy(original)
        for key,filename in (('guest','guest.elf'),('image','guest32.elf'),('observer','observer.o')):
            path=directory/filename
            path.write_bytes(checker.read(original[key]))
            report[key]=checker.identity(path)
        patches=[]
        mutate(name,report,patches)
        build=directory/'build.json'
        build.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
        observed=None
        try:
            checker.prove(build,args.checker_root,args.inspector,args.rf_provider_report)
        except (ValueError,AssertionError) as exc:
            observed=str(exc)
        require(observed is not None and error in observed,name+': expected refusal absent: '+str(observed))
        record=dict(name=name,status='PASS',expected_refusal=error,observed_refusal=observed,
            build_report=checker.identity(build),changed_files={key:report[key] for key in ('guest','image','observer')},
            identity_receipts_refreshed_for_mutants=True,patches=patches)
        (directory/'result.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        records.append(record)
        print(name+' PASS',flush=True)
    require({p:checker.identity(p) for p in original_inputs}==original_inputs,'original proof inputs changed')
    report=dict(schema='heptakernel.owner-current-frame-rf-linked-stack-controls.v1',status='PASS',
        controls=records,control_count=len(records),baseline=checker.identity(args.output/'baseline.json'),
        original_inputs=original_inputs,all_original_inputs_reread=True,
        altered_image_executions=0,target_executions=0,guest_executions=0,
        complete_runtime_stack_qualified=False)
    output=args.output/'report.json'
    output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps(dict(status='PASS',controls=len(records),report=checker.identity(output)),sort_keys=True))


if __name__=='__main__':
    main()
