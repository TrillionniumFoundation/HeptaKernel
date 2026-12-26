#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls against complete copied owner and raw IRQ ELF objects."""
from __future__ import annotations
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Object controls require assertions')


def load_inspector(path):
    spec=importlib.util.spec_from_file_location('_owner_stack_inspector_controls',path)
    module=importlib.util.module_from_spec(spec)
    sys.modules[spec.name]=module
    spec.loader.exec_module(module)
    return module


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--owner-object',type=Path,required=True)
    p.add_argument('--owner-sha256',required=True)
    p.add_argument('--irq-object',type=Path,required=True)
    p.add_argument('--irq-sha256',required=True)
    p.add_argument('--checker-root',type=Path,required=True)
    p.add_argument('--inspector',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    root=args.output.resolve()
    root.mkdir(parents=True,exist_ok=False)
    inspect=load_inspector(args.inspector)
    require=inspect.require
    original={str(p.resolve()):inspect.identity(p)
              for p in (args.owner_object,args.irq_object,args.inspector,Path(__file__))}
    baseline=inspect.inspect(args.owner_object,args.irq_object,args.checker_root,
                             args.owner_sha256,args.irq_sha256)
    require(all(baseline['conditional_caller_bounds']['fits_stated_capacities'].values()),
            'baseline conditional capacity is not established')
    (root/'baseline.json').write_text(json.dumps(baseline,indent=2,sort_keys=True)+'\n')
    module=inspect.load_base(args.checker_root)
    owner_raw=args.owner_object.read_bytes()
    irq_raw=args.irq_object.read_bytes()
    owner_parsed=module.elf(owner_raw)
    irq_parsed=module.elf(irq_raw)
    text_offset=owner_parsed['sections']['.text']['offset']
    irq_offset=irq_parsed['sections']['.text']['offset']
    roots=baseline['owner']['roots']
    def patch_at(raw,at,old,new):
        require(len(old)==len(new) and raw[at:at+len(old)]==old,
                'mutation anchor changed')
        return raw[:at]+new+raw[at+len(old):],{
            'file_offset':at,'old_hex':old.hex(),'new_hex':new.hex()}
    cases=[]
    symbol=roots['f27']['symbol'].encode()
    strings=owner_parsed['sections']['.strtab']
    where=strings['data'].find(symbol+b'\0')
    require(where>=0 and strings['data'].count(symbol+b'\0')==1,
            'export spelling anchor differs')
    changed,patch=patch_at(owner_raw,strings['offset']+where,symbol[:1],b'z')
    cases.append(('complete-owner-inventory',changed,irq_raw,patch,
                  'owner export inventory differs',None))
    changed,patch=patch_at(owner_raw,text_offset+roots['f27']['symbol_offset'],b'\x55',b'\x90')
    cases.append(('canonical-frame-entry',changed,irq_raw,patch,
                  'native target lacks supported frame entry',None))
    atomic=baseline['additive_instruction_admission']['all_object_occurrences'][0]
    changed,patch=patch_at(owner_raw,text_offset+atomic,b'\xf0',b'\x90')
    cases.append(('qualified-atomic-encoding',changed,irq_raw,patch,
                  'unsupported instruction',None))
    for function,capacity_key,label in (
            ('f19','f19_boot','bootstrap-capacity'),
            ('f26','f26','task-capacity')):
        at=text_offset+roots[function]['symbol_offset']+4
        require(owner_raw[at:at+3]==b'\x48\x81\xec','wrapper allocation opcode changed')
        old=owner_raw[at+3:at+7]
        changed,patch=patch_at(owner_raw,at+3,old,struct.pack('<I',32768))
        cases.append((label,changed,irq_raw,patch,None,capacity_key))
    irq_symbol=next(row for row in irq_parsed['symbols'].values() if row['info']>>4==1)
    start=irq_offset+irq_symbol['value']
    changed,patch=patch_at(irq_raw,start+inspect.RAW_IRQ_CALL_OFFSET,
                          b'\xff\xd0',b'\xff\xd1')
    cases.append(('raw-irq-callback-register',owner_raw,changed,patch,
                  'raw IRQ export bytes differ',None))
    changed,patch=patch_at(irq_raw,start+inspect.RAW_IRQ_SWITCH_OFFSET,
                          b'\x48\x89\xc4',b'\x48\x89\xcc')
    cases.append(('raw-irq-selected-stack',owner_raw,changed,patch,
                  'raw IRQ export bytes differ',None))
    results=[]
    for label,owner_bytes,irq_bytes,patch,error,capacity_key in cases:
        folder=root/label;folder.mkdir()
        owner=folder/'owner.o';irq=folder/'irq.o'
        owner.write_bytes(owner_bytes);irq.write_bytes(irq_bytes)
        identities={'owner':inspect.identity(owner),'irq':inspect.identity(irq)}
        actual_error=None;proof=None
        try:
            proof=inspect.inspect(owner,irq,args.checker_root,
                identities['owner']['sha256'],identities['irq']['sha256'])
        except (ValueError,AssertionError) as exc:
            actual_error=str(exc)
        if error is not None:
            require(actual_error is not None and error in actual_error,
                    label+': intended refusal not observed: '+str(actual_error))
            result={'expected_refusal':error,'observed_refusal':actual_error}
        else:
            require(actual_error is None and proof is not None,
                    label+': bounds did not complete: '+str(actual_error))
            require(proof['conditional_caller_bounds']['fits_stated_capacities'][capacity_key] is False,
                    label+': inflated actual stack was not reported beyond fixed capacity')
            require(proof['complete_runtime_stack_qualified'] is False,
                    label+': partial object inspection promoted to runtime authority')
            result={'expected_capacity_failure':capacity_key,
                    'observed_bounds':proof['conditional_caller_bounds']}
            (folder/'proof.json').write_text(json.dumps(proof,indent=2,sort_keys=True)+'\n')
        record={'name':label,'status':'PASS','inputs':identities,'patch':patch,
                'expected_hashes_refreshed_for_mutant':True,**result}
        (folder/'result.json').write_text(json.dumps(record,indent=2,sort_keys=True)+'\n')
        results.append(record)
        print(label+' PASS',flush=True)
    require({name:inspect.identity(Path(name)) for name in original}==original,
            'original artifacts or controls changed')
    require({name:inspect.identity(Path(name)) for name in baseline['source_inputs']}==
            baseline['source_inputs'],'analyzer inputs changed')
    require(inspect.identity(Path(baseline['decoder']['path']))==
            {k:v for k,v in baseline['decoder'].items() if k!='version'},'decoder changed')
    report={'schema':'heptakernel.owner-current-frame-object-stack-controls.v1',
        'status':'PASS','controls':results,'control_count':len(results),
        'baseline':inspect.identity(root/'baseline.json'),'original_inputs':original,
        'source_inputs':baseline['source_inputs'],'decoder':baseline['decoder'],
        'all_inputs_reread':True,'altered_object_executions':0,
        'guest_executions':0,'complete_runtime_stack_qualified':False}
    (root/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':report['status'],'controls':len(results),
                      'report':inspect.identity(root/'report.json')},sort_keys=True))


if __name__=='__main__':
    main()
