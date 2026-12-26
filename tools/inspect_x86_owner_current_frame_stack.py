#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind scalar owner stack bounds and the exact qualified raw IRQ export.

Object evidence only. Complete linked-image, caller, timer EOI, exception and
actual CPU/interrupt-provenance qualification remains a separate gate.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Owner stack inspection requires assertions')

BASE_CHECKER_SHA256 = '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
EXPORTS = ('f0','f1','f2','f3','f4','f17','f19','f21','f22','f25','f26','f27')
ENTRIES = ('f19','f21','f26','f27')
ALIASES = {'f19':'hia_owner_lease_initialize','f21':'hia_owner_lease_step',
    'f26':'hia_owner_lease_select_mutate','f27':'hia_owner_current_frame',
    'f4':'hia_owner_lease_select','f25':'hia_owner_lease_mutate'}
ALIASES.update({name:'hia_owner_lease_'+name for name in EXPORTS if name not in ALIASES})
RAW_IRQ_ENCODING = bytes.fromhex('5053515256575541504151415241534154415541564157fc4889e04885c075020f0ba80f74020f0b4889c248c1ea2f4885d274020f0b488d909f00000048c1ea2f4885d274020f0b9c5a48f7c20002000074020f0b668cca6683fa1874020f0b668cd26683fa1074020f0b4883b8800000001874020f0b4883b8980000001074020f0b488b50784885d275020f0b48c1ea2f4885d274020f0b488b90900000004885d275020f0bf6c20f74020f0b48c1ea2f4885d274020f0b488b908800000048f7c228f5ffff74020f0bf6c20275020f0b4889c7b9010100c00f3248c1e2204809d04885c075020f0ba80774020f0b4889c248c1ea2f4885d274020f0b488b004885c075020f0b4889c248c1ea2f4885d274020f0b4883e4f0ffd04885c075020f0ba80f74020f0b4889c248c1ea2f4885d274020f0b488d909f00000048c1ea2f4885d274020f0b9c5a48f7c20002000074020f0b668cca6683fa1874020f0b668cd26683fa1074020f0b4883b8800000001874020f0b4883b8980000001074020f0b488b50784885d275020f0b48c1ea2f4885d274020f0b488b90900000004885d275020f0bf6c20f74020f0b48c1ea2f4885d274020f0b488b908800000048f7c228f5ffff74020f0bf6c20275020f0b4889c4415f415e415d415c415b415a415941585d5f5e5a595b5848cf0f0b')
RAW_IRQ_PREFIX_BYTES = 284
RAW_IRQ_CALL_OFFSET = 282
RAW_IRQ_SWITCH_OFFSET = 467
LOCK_CMPXCHG64 = bytes.fromhex('f0480fb10a')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {'path':str(path),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest()}


def load_base(checker_root):
    path = Path(checker_root).resolve()/'tools/check_disk_init_boot_stack.py'
    require(identity(path)['sha256'] == BASE_CHECKER_SHA256, 'base analyzer identity differs')
    # A private module keeps the additive LOCK admission out of every existing
    # baseline verifier and its cached globals.
    name = '_hepta_owner_private_boot_stack'
    spec = importlib.util.spec_from_file_location(name,path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    module.ORDINARY = module.ORDINARY | {'lock'}
    return module


def object_text(module,path):
    raw = Path(path).read_bytes()
    obj = module.elf(raw)
    require(obj['bits']==64 and obj['machine']==62 and obj['kind']==1,
            'expected x86-64 relocatable object')
    section = obj['sections'].get('.text')
    require(section and section['address']==0 and section['size']>0 and section['flags']==6,
            'unbound object text')
    require(all(s['size']==0 for s in obj['sections'].values() if s['type'] in (4,9)),
            'object has unresolved relocations')
    require(all(not s['size'] or not s['flags']&2 or s['name']=='.text'
                for s in obj['sections'].values()),'unexpected allocated object section')
    globals_={name:row for name,row in obj['symbols'].items() if row['info']>>4==1}
    require(globals_ and all(row['section']==section['index'] and row['info']&15==2
                            and row['size']>0 and 0<=row['value']
                            and row['value']+row['size']<=section['size']
                            for row in globals_.values()),
            'object export lacks bounded function text')
    return obj,section['data'],globals_


def inspect(owner,irq,checker_root,owner_sha256,irq_sha256):
    before={str(Path(p).resolve()):identity(p) for p in (owner,irq,__file__)}
    require(before[str(Path(owner).resolve())]['sha256']==owner_sha256,
            'owner object identity differs')
    require(before[str(Path(irq).resolve())]['sha256']==irq_sha256,
            'raw IRQ object identity differs')
    base=load_base(checker_root)
    source_paths=set(base.source_paths())|{Path(__file__).resolve(),
        Path(base.elf.__globals__['__file__']).resolve()}
    source_before={str(p.resolve()):identity(p) for p in source_paths}
    objdump=Path(shutil.which('objdump') or '')
    require(objdump.is_file(),'objdump is unavailable')
    decoder_before=identity(objdump)
    decoder_version=subprocess.run([str(objdump),'--version'],capture_output=True,
                                   text=True,check=True,timeout=30).stdout.splitlines()[0]
    obj,text,exports=object_text(base,owner)
    if set(exports)==set(EXPORTS):
        names={name:name for name in EXPORTS}
    else:
        require(set(exports)==set(ALIASES.values()),'owner export inventory differs')
        names=dict(ALIASES)
    instructions=base.decode(text,0,objdump)
    atomic=[]
    for address,insn in instructions.items():
        if insn.operation=='lock':
            require(insn.raw==LOCK_CMPXCHG64 and
                    insn.operands=='cmpxchg QWORD PTR [rdx],rcx',
                    'unmodeled locked instruction')
            atomic.append(address)
    require(atomic,'owner object lacks its admitted locked operations')
    analyzer=base.Analyzer(instructions,[(0,len(text))],{},-1,1<<20)
    roots={}
    for name in ENTRIES:
        symbol=exports[names[name]]
        result=analyzer.function(symbol['value'])
        require(result['return_sites']>0,'owner entry has no balanced return')
        roots[name]={'symbol':names[name],'symbol_offset':symbol['value'],
                     'symbol_bytes':symbol['size'],**result,
                     'including_external_call_bytes':8+result['bytes']}
    irq_obj,irq_text,irq_exports=object_text(base,irq)
    require(set(irq_exports) in ({'f0'},{'hia_irq_entry'}),'raw IRQ export inventory differs')
    irq_symbol=next(iter(irq_exports.values()))
    actual=irq_text[irq_symbol['value']:irq_symbol['value']+irq_symbol['size']]
    require(actual==RAW_IRQ_ENCODING,'raw IRQ export bytes differ')
    require(actual[RAW_IRQ_CALL_OFFSET:RAW_IRQ_CALL_OFFSET+2]==b'\xff\xd0',
            'raw IRQ callback CALL differs')
    require(actual[RAW_IRQ_SWITCH_OFFSET:RAW_IRQ_SWITCH_OFFSET+3]==b'\x48\x89\xc4',
            'raw IRQ terminal stack switch differs')
    # The existing caller's three pushes and its frozen stack extents are
    # stated conditions here, not a substituted full-image proof.
    callback_prefix_bytes=40+120+8+24
    task_bounds={name:callback_prefix_bytes+roots[name]['including_external_call_bytes']
                 for name in ('f21','f26','f27')}
    boot_bound=roots['f19']['including_external_call_bytes']
    require({p:identity(Path(p)) for p in before}==before,'input object or inspector changed')
    require({p:identity(Path(p)) for p in source_before}==source_before,
            'bound analyzer sources changed')
    require(identity(objdump)==decoder_before,'decoder changed')
    return {
      'schema':'heptakernel.owner-current-frame-object-stack.v1',
      'status':'OBJECT_STACK_BOUNDS_ESTABLISHED',
      'scope':'Four actual owner exports plus exact raw IRQ export; caller and linked images remain separate',
      'inputs':before,'source_inputs':source_before,
      'decoder':{**decoder_before,'version':decoder_version},
      'base_analyzer_sha256':BASE_CHECKER_SHA256,
      'additive_instruction_admission':{
        'encoding_hex':LOCK_CMPXCHG64.hex(),'rendering':'lock cmpxchg QWORD PTR [rdx],rcx',
        'stack_effect_bytes':0,'private_analyzer_module':True,
        'all_object_occurrences':atomic},
      'owner':{'text_bytes':len(text),'text_sha256':hashlib.sha256(text).hexdigest(),
               'exports':{k:{'value':v['value'],'size':v['size']} for k,v in exports.items()},
               'roots':roots,
               'functions':sorted(analyzer.functions.values(),key=lambda r:r['start']),
               'reachable_instructions':len(analyzer.decoded_reachable),
               'reachable_trap_sites':sorted(analyzer.trap_sites)},
      'raw_irq':{'export':irq_symbol['name'],'symbol_offset':irq_symbol['value'],
        'symbol_bytes':irq_symbol['size'],'export_sha256':hashlib.sha256(actual).hexdigest(),
        'exact_export_hex':actual.hex(),'hardware_frame_bytes':40,
        'saved_gpr_bytes':120,'temporary_flags_bytes':8,
        'callback_call_offset':RAW_IRQ_CALL_OFFSET,'callback_call_return_offset':RAW_IRQ_PREFIX_BYTES,
        'terminal_stack_switch_offset':RAW_IRQ_SWITCH_OFFSET,
        'callback_return_address_bytes':8,
        'alignment_adjustment_bytes_under_stated_preconditions':0},
      'conditional_caller_bounds':{
        'caller_source':'tests/fixtures/x86_owner_current_frame_caller_v1.S',
        'caller_source_sha256':'372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587',
        'boot_stack_bytes':8192,'task_stack_bytes':16384,
        'boot_f19_bytes':boot_bound,'boot_unused_after_f19_bytes':8192-boot_bound,
        'task_owner_call_bytes':task_bounds,
        'task_unused_bytes':{k:16384-v for k,v in task_bounds.items()},
        'fits_stated_capacities':{'f19_boot':boot_bound<=8192,
                                 **{k:v<=16384 for k,v in task_bounds.items()}},
        'preconditions':[
          'Fixed no-stack-use task enters with a 16-byte aligned task stack top',
          'A no-error-code long-mode IRQ contributes exactly the retained 40-byte hardware frame',
          'Raw IRQ export and its GS callback descriptor bind to the actual caller',
          'irq_dispatch preserves exactly rbp/r12/r13 with three pushes',
          'f21, f27 and f26 are separate calls; no extra live frame is introduced',
          'Initial f19 is called on the stated 8192-byte bootstrap stack'],
        'remaining_proofs':['linked ELF binding','actual callback instruction and call binding',
          'timer EOI f4 transitive bound','whole bootstrap path bound',
          'fault/NMI/SMI and other CPU exclusion or separate bounds',
          'real IRQ, frame lifetime and physical ownership qualification']},
      'all_inputs_reread':True,'target_executions':0,'guest_executions':0,
      'complete_runtime_stack_qualified':False,
      'whole_linux_acceptance':'HOLD'}


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--owner-object',type=Path,required=True)
    p.add_argument('--owner-sha256',required=True)
    p.add_argument('--irq-object',type=Path,required=True)
    p.add_argument('--irq-sha256',required=True)
    p.add_argument('--checker-root',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    args=p.parse_args()
    report=inspect(args.owner_object,args.irq_object,args.checker_root,
                   args.owner_sha256,args.irq_sha256)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({'status':report['status'],'report':identity(args.output),
                     'roots':{k:v['bytes'] for k,v in report['owner']['roots'].items()},
                     'conditional_caller_bounds':report['conditional_caller_bounds']},sort_keys=True))


if __name__=='__main__':
    main()

