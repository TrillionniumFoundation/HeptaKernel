#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bound the frozen owner caller's actual bootstrap and IRQ stack paths.

This additive check reads both complete linked images and their object inputs.
It does not execute target code, replace native gates, or establish arbitrary
fault, NMI, SMI, concurrent-CPU, or physical-memory ownership safety.
"""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Linked owner stack verification requires assertions')

CALLER_SHA = '372c02b756f1343fc33c905d24b66b9883e60570fbdf3f92cc958830c3b3f587'
LINKER_SHA = '97c607d81c42b711acde017b35c15609502ce3b7bb823b802110fb03361a12cb'
RAW_PINS = {
    'schedule':'e3ff686aa2f6ae3f7698e1d61fe1fc42ef8e707cab2001635e76dc5d96f86381',
    'restore':'dd2f89a4864066746d4229fa22745380e29b77ca65e323ddcb53115a3b46e419',
    'irq':'f42b5bc59894dd99ec6bbb42f01e9ea2da4843931103e8438717cb9cb415331a'}
ALIASES = {'schedule':{},'restore':{'f0':'hia_restore_frame'},'irq':{'f0':'hia_irq_entry'}}


def require(value, message):
    if not value:
        raise ValueError(message)


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(identity(row['path']) == row, 'artifact identity differs: '+row['path'])
    return Path(row['path']).read_bytes()


def module_at(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def bytes_at(image, address, size):
    sections = [s for s in image['sections'].values() if s['flags'] & 2 and
        s['type'] == 1 and s['address'] <= address and address+size <= s['address']+s['size']]
    require(len(sections) == 1, 'byte range lacks a unique allocated section')
    s = sections[0]
    return s['data'][address-s['address']:address-s['address']+size]


def image_binding(base, report):
    raws = [read(report[key]) for key in ('guest','image')]
    images = [base.elf(raw) for raw in raws]
    require([(e['bits'],e['kind']) for e in images] == [(64,2),(32,2)], 'linked image types differ')
    allocated = None
    symbols = None
    for image, raw in zip(images, raws):
        current = {n:(s['address'],s['size'],s['type'],s['flags'],s['data'])
                   for n,s in image['sections'].items() if s['flags'] & 2}
        require(set(current) == {'.multiboot','.text','.rodata','.bss'}, 'allocated section inventory differs')
        if allocated is not None:
            require(allocated == current, 'ELF32/ELF64 allocated bytes differ')
        allocated = current
        current_symbols = {n:(r['value'],r['size'],r['info'],r['other'],
            image['sections'][next(k for k,s in image['sections'].items() if s['index']==r['section'])]['name']
            if 0 < r['section'] < 0xff00 else r['section']) for n,r in image['symbols'].items()}
        if symbols is not None:
            require(symbols == current_symbols, 'ELF32/ELF64 symbol identity differs')
        symbols = current_symbols
        require(image['entry'] == image['symbols']['_start']['value'], 'entry is not frozen _start')
        loads = sorted((s for s in image['segments'] if s['type']==1),key=lambda s:s['address'])
        require(len(loads)==2 and [s['flags'] for s in loads]==[5,6], 'load permissions differ')
        require(all(s['address']==s['physical'] and s['memory_bytes'] and
                    0x100000<=s['address']<s['address']+s['memory_bytes']<0x400000 for s in loads),
                'load address range differs')
        require(loads[0]['address']+loads[0]['memory_bytes']<=loads[1]['address'], 'load segments overlap')
        for s in image['sections'].values():
            if not s['flags']&2 or not s['size']:
                continue
            owners = [p for p in loads if p['address']<=s['address'] and
                      s['address']+s['size']<=p['address']+p['memory_bytes']]
            require(len(owners)==1, 'allocated section lacks unique load segment')
            p = owners[0]
            require(bool(s['flags']&1)==bool(p['flags']&2) and
                    (not s['flags']&4 or p['flags']&1), 'section/load permissions differ')
            if s['type']==1:
                offset = p['offset']+s['address']-p['address']
                require(s['address']+s['size']<=p['address']+p['file_bytes'] and
                        s['offset']==offset and raw[offset:offset+s['size']]==s['data'],
                        'section bytes are not loaded bytes')
            else:
                require(s['type']==8 and s['name']=='.bss' and p['flags']==6 and
                        s['address']>=p['address']+p['file_bytes'], 'unmodeled zero-filled region')
    return images, {n:r['value'] for n,r in images[0]['symbols'].items()}


def bind_observer(base, raw, images):
    """Independently apply every frozen assembly RELA entry to its linked bytes."""
    obj = base.elf(raw)
    require((obj['bits'],obj['kind'],obj['machine'])==(64,1,62), 'caller is not an ELF64 object')
    mapping = {'.text.boot':'.text','.multiboot':'.multiboot','.rodata':'.rodata','.bss':'.bss'}
    allocated = {n:s for n,s in obj['sections'].items() if s['flags']&2 and s['size']}
    require(set(allocated)==set(mapping), 'caller allocated sections differ')
    indexed = {s['index']:s for s in obj['sections'].values()}
    table = obj['sections']['.symtab']
    strings = indexed[table['link']]['data']
    require(table['stride']==24, 'caller symbol stride differs')
    symbols=[]
    for off in range(0,table['size'],24):
        n,info,other,section,value,size=struct.unpack_from('<IBBHQQ',table['data'],off)
        symbols.append((strings[n:].split(b'\0',1)[0].decode(),section,value))
    receipts=[]
    for image in images:
        resolved=[]
        for name,section,value in symbols:
            if section==0:
                address=image['symbols'][name]['value'] if name else 0
            elif section==0xfff1:
                address=value
            elif indexed[section]['name'] in mapping:
                address=image['sections'][mapping[indexed[section]['name']]]['address']+value
            else:
                require(not name and value==0, 'unmodeled caller symbol section')
                address=0
            if name:
                require(image['symbols'][name]['value']==address, 'caller symbol binding differs: '+name)
            resolved.append(address)
        for name,section in allocated.items():
            destination=image['sections'][mapping[name]]
            require(section['flags']==destination['flags'] and section['type']==destination['type'] and
                    section['size']<=destination['size'], 'caller section geometry differs')
            if section['type']==8:
                require(section['size']==destination['size'], 'caller BSS extent differs')
                continue
            patched=bytearray(section['data'])
            count=0
            for reloc in obj['sections'].values():
                if reloc['type'] not in (4,9) or not reloc['size']:
                    continue
                require(reloc['type']==4 and reloc['stride']==24, 'unsupported caller relocation table')
                if reloc['info']!=section['index']:
                    continue
                require(reloc['link']==table['index'], 'caller relocation symbol table differs')
                for off in range(0,reloc['size'],24):
                    at,info,addend=struct.unpack_from('<QQq',reloc['data'],off)
                    kind,symbol=info&0xffffffff,info>>32
                    require(kind in (1,2,4,10,11) and symbol<len(resolved), 'unsupported caller relocation')
                    if kind==4:
                        # This static image has no PLT. A PLT32 source CALL
                        # must resolve directly to a defined native function.
                        public=image['symbols'].get(symbols[symbol][0])
                        require(public is not None and public['info']==18 and
                                public['section']==image['sections']['.text']['index'],
                                'PLT32 caller relocation lacks a direct native function')
                    width=8 if kind==1 else 4
                    value=resolved[symbol]+addend-(destination['address']+at if kind in (2,4) else 0)
                    require(at+width<=len(patched), 'caller relocation outside section')
                    patched[at:at+width]=value.to_bytes(width,'little',signed=kind in (2,4,11))
                    count+=1
            require(bytes_at(image,destination['address'],len(patched))==patched,
                    'whole relocated caller differs from image')
            if image['bits']==64:
                receipts.append(dict(section=name,address=destination['address'],bytes=len(patched),
                                     relocations=count,sha256=hashlib.sha256(patched).hexdigest()))
    return receipts


def bootstrap32(s):
    u32=lambda n:struct.pack('<I',n)
    value=bytearray.fromhex('fafc3d02b0ad2b0f85')
    value+=struct.pack('<i',s['fail32']-(s['_start']+13))
    value+=bytes.fromhex('0f0115')+u32(s['gdt_ptr'])+b'\xea'+u32(s['protected32'])+bytes.fromhex('0800')
    require(s['_start']+len(value)==s['protected32'], 'protected32 entry moved')
    value+=bytes.fromhex('66b810008ed88ec08ed0bc')+u32(s['stack32_top'])
    value+=bytes.fromhex('31c0bf')+u32(s['pml4'])+bytes.fromhex('b900100000f3ab')
    for source,destination in (('pdpt',s['pml4']),('pd0',s['pdpt']),('pd3',s['pdpt']+24)):
        value+=b'\xb8'+u32(s[source])+bytes.fromhex('83c803a3')+u32(destination)
    value+=b'\xbf'+u32(s['pd0'])+bytes.fromhex('b883000000b9000200008907c7470400000000050000200083c708e2edc705')
    value+=u32(s['pd3']+503*8)+bytes.fromhex('9b00e0fe0f20e083c8200f22e0b8')+u32(s['pml4'])
    value+=bytes.fromhex('0f22d8b9800000c00f320d000100000f300f20c00d000001800f22c0ea')
    value+=u32(s['long64'])+bytes.fromhex('1800')
    require(s['_start']+len(value)==s['fail32'], 'fail32 entry moved')
    value+=bytes.fromhex('b81200000066baf400effaf4ebfc')
    require(s['_start']+len(value)==s['long64'], 'long64 entry moved')
    return bytes(value)


class CallerAnalyzer:
    """Exact stack-state merges for the frozen assembly's reachable CFG.

    RBP/R12/R13 in this caller carry data pointers, not implicit stack aliases.
    Explicit RSP-relative memory and unmodeled stack writes are rejected. The
    native analyzer independently validates every compiler frame and call tree.
    """
    def __init__(self,base,instructions,lower,upper,native,exports,symbols):
        self.base=base
        self.instructions=instructions
        self.lower,self.upper=lower,upper
        self.native,self.exports,self.symbols=native,exports,symbols
        self.results={}
        self.active=set()

    def function(self,start,origin,allow_return):
        key=(start,origin,allow_return)
        require(key not in self.active, 'recursive assembly call graph')
        if key in self.results:
            return self.results[key]
        self.active.add(key)
        todo=[(start,0,(),False)]
        states={}
        maximum,local_maximum=0,0
        calls=[]
        chain=[start]
        returns,halts,handoffs=0,[],[]
        while todo:
            address,debt,saved,disabled=todo.pop()
            state=(debt,saved,disabled)
            if address in states:
                require(states[address]==state, 'inconsistent caller stack at CFG merge '+hex(address))
                continue
            require(self.lower<=address<self.upper, 'caller control leaves assembly region')
            ins=self.instructions.get(address)
            require(ins is not None and ins.following<=self.upper, 'caller target is not an instruction boundary')
            states[address]=state
            op,args=ins.operation,ins.operands
            if op in ('call','jmp',*self.base.CONDITIONAL):
                target=self.base.direct_target(ins)
                if op=='call':
                    require((origin-debt)%16==0, 'unaligned caller CALL')
                    if target==self.symbols['sample']:
                        child=self.function(target,8,True)
                    else:
                        require(target in self.exports, 'caller CALL lacks bound native export')
                        child=self.native.function(target)
                    bound=debt+8+child['bytes']
                    calls.append(dict(address=address,target=target,caller_debt=debt,bound=bound))
                    if bound>maximum:
                        maximum,chain=bound,[start]+child['chain']
                    if target==self.symbols['hia_restore_frame']:
                        handoffs.append(address)
                        continue
                elif op=='jmp':
                    todo.append((target,debt,saved,disabled))
                    continue
                else:
                    todo.append((target,debt,saved,disabled))
            elif op=='push':
                register=self.base.push_pop_register(ins,True)
                debt+=8
                saved=saved+((debt,register),)
            elif op=='pop':
                register=self.base.push_pop_register(ins,False)
                require(saved and saved[-1]==(debt,register), 'caller POP does not restore matching saved register')
                saved=saved[:-1]
                debt-=8
            elif op=='ret':
                require(ins.raw==b'\xc3' and allow_return and debt==0 and not saved,
                        'unbalanced or unexpected caller return')
                returns+=1
                continue
            elif op=='hlt':
                require(ins.raw==b'\xf4' and disabled, 'caller halt lacks preceding CLI')
                halts.append(dict(address=address,live_stack_bytes=debt))
                continue
            elif op in self.base.ORDINARY:
                require(op!='lock', 'caller adds an unmodeled locked instruction')
                destination=args.split(',',1)[0]
                if op not in self.base.READ_ONLY and destination in self.base.SP_NAMES:
                    require(destination=='rsp' and op in ('sub','add'), 'unmodeled caller stack-pointer write')
                    extent=self.base.immediate(args)
                    debt+=extent if op=='sub' else -extent
                    require(not saved or debt>=saved[-1][0], 'caller allocation crosses a saved register')
                require(not any(re.search(r'\b(?:rsp|esp|sp|spl)\b',a)
                    for a in re.findall(r'\[([^\]]+)\]',args)), 'unmodeled caller stack-relative memory')
                if op=='cli':
                    require(ins.raw==b'\xfa', 'unknown CLI encoding')
                    disabled=True
            else:
                raise ValueError('unsupported caller instruction at '+hex(address)+': '+op+' '+args)
            require(0<=debt<=16384 and maximum<=16384, 'caller stack allocation exceeds fixed domain')
            local_maximum=max(local_maximum,debt)
            if debt>maximum:
                maximum,chain=debt,[start]
            todo.append((ins.following,debt,saved,disabled))
        result=dict(start=start,bytes=maximum,local_bytes=local_maximum,chain=chain,
                    instructions=len(states),return_sites=returns,calls=calls,
                    halt_sites=halts,terminal_handoff_calls=handoffs)
        self.active.remove(key)
        self.results[key]=result
        return result


def prove(build_path,checker_root,inspector_path):
    before={str(Path(p).resolve()):identity(p) for p in (build_path,inspector_path,__file__)}
    report=json.loads(Path(build_path).read_bytes())
    require(report['caller_macros']==[] and report['fixture_changed'] is False,
            'caller is not the unchanged default fixture')
    require(report['caller_source']['sha256']==CALLER_SHA and
            report['linker_source']['sha256']==LINKER_SHA, 'frozen caller/linker identity differs')
    for key in ('caller_source','linker_source','observer','owner_report','guest','image'):
        row=report[key]
        read(row)
        before[row['path']]=row
    inspector=module_at('_owner_linked_object_inspector',inspector_path)
    base=inspector.load_base(checker_root)
    sources=set(base.source_paths())|{Path(__file__).resolve(),Path(inspector_path).resolve(),
        Path(base.elf.__globals__['__file__']).resolve()}
    before.update({str(p.resolve()):identity(p) for p in sources})
    decoder=Path(shutil.which('objdump') or '')
    require(decoder.is_file(), 'objdump unavailable')
    before[str(decoder.resolve())]=identity(decoder)
    images,symbols=image_binding(base,report)
    caller_binding=bind_observer(base,read(report['observer']),images)
    objects={}
    spans=[]
    instructions={}
    exports=set()
    require(set(report['providers'])=={'schedule','restore','irq','owner'}, 'provider inventory differs')
    for name,row in report['providers'].items():
        read(row['object'])
        before[row['object']['path']]=row['object']
        obj,text,public=inspector.object_text(base,row['object']['path'])
        if name!='owner':
            original=row['original_object']
            require(original['sha256']==RAW_PINS[name], 'original provider object pin differs')
            read(original)
            before[original['path']]=original
            _,old,old_public=inspector.object_text(base,original['path'])
            wanted={ALIASES[name].get(n,n):(r['value'],r['size']) for n,r in old_public.items()}
            require(text==old and wanted=={n:(r['value'],r['size']) for n,r in public.items()},
                    'whole provider alias relation differs')
        else:
            require(set(public)==set(inspector.ALIASES.values()), 'owner alias inventory differs')
            owner_report=json.loads(read(report['owner_report']))
            require(owner_report['object']==row['object'], 'owner compilation report/object binding differs')
        shifts={symbols[n]-r['value'] for n,r in public.items()}
        require(len(shifts)==1, 'public aliases do not identify one whole object')
        address=shifts.pop()
        require(all(bytes_at(image,address,len(text))==text for image in images),
                'whole native object absent from loaded image')
        for n,r in public.items():
            for image in images:
                actual=image['symbols'][n]
                require(actual['value']==address+r['value'] and actual['size']==r['size'] and
                        actual['info']==r['info'] and actual['section']==image['sections']['.text']['index'],
                        'native symbol extent differs')
        spans.append((address,address+len(text)))
        decoded=base.decode(text,address,decoder)
        for ins in decoded.values():
            if ins.operation=='lock':
                require(ins.raw==inspector.LOCK_CMPXCHG64 and
                        ins.operands=='cmpxchg QWORD PTR [rdx],rcx', 'unmodeled native locked instruction')
        require(not set(decoded)&set(instructions), 'decoded native spans overlap')
        instructions.update(decoded)
        exports.update(address+r['value'] for r in public.values())
        objects[name]=dict(address=address,bytes=len(text),text_sha256=hashlib.sha256(text).hexdigest(),
            exports={n:dict(address=address+r['value'],bytes=r['size'],offset=r['value']) for n,r in public.items()})
    spans.sort()
    require(all(a[1]<=b[0] for a,b in zip(spans,spans[1:])), 'native text spans overlap')
    code=images[0]['sections']['.text']
    require(symbols['_start']==code['address'] and symbols['long64']<spans[0][0], 'caller span differs')
    prefix=bootstrap32(symbols)
    require(all(bytes_at(i,symbols['_start'],len(prefix))==prefix for i in images), '32-bit bootstrap prefix differs')
    setup=bytes.fromhex('66b810008ed88ec08ed0488d25')
    setup+=struct.pack('<i',symbols['stack64_top']-(symbols['long64']+17))
    require(all(bytes_at(i,symbols['long64'],len(setup))==setup for i in images), '64-bit stack establishment differs')
    assembly=bytes_at(images[0],symbols['long64'],spans[0][0]-symbols['long64'])
    decoded_assembly=base.decode(assembly,symbols['long64'],decoder)
    restore=objects['restore']
    restore_text=bytes_at(images[0],restore['address'],restore['bytes'])
    suffix=inspector.RAW_IRQ_ENCODING[284:]
    positions=[i for i in range(len(restore_text)) if restore_text.startswith(suffix,i)]
    require(len(positions)==1, 'restore lacks the exact qualified frame sequence')
    switch=restore['address']+positions[0]+183
    require(bytes_at(images[0],switch,len(base.ENTER_TAIL))==base.ENTER_TAIL, 'restore terminal tail differs')
    native=base.Analyzer(instructions,spans,{},switch,16384)
    irq=objects['irq']['exports']['hia_irq_entry']
    require(bytes_at(images[0],irq['address'],irq['bytes'])==inspector.RAW_IRQ_ENCODING,
            'raw IRQ exact export differs')
    caller=CallerAnalyzer(base,decoded_assembly,symbols['long64'],spans[0][0],native,exports,symbols)
    boot=caller.function(symbols['long64']+len(setup),0,False)
    callback=caller.function(symbols['irq_dispatch'],8,True)
    tasks={str(n):caller.function(symbols['task%d_loop'%n],0,False) for n in (0,1)}
    require(callback['return_sites']==1 and boot['terminal_handoff_calls'], 'caller balanced return/handoff absent')
    require({c['target'] for c in callback['calls']}=={
        symbols[n] for n in ('hia_owner_lease_step','hia_owner_current_frame','hia_owner_lease_select_mutate','f4')},
        'callback native call inventory differs')
    require(all(c['caller_debt']==24 for c in callback['calls']), 'callback saved-register geometry differs')
    require(all(not t['calls'] and not t['return_sites'] for t in tasks.values()), 'task loops gained calls or returns')
    capacities={}
    for name,size in (('stack32',4096),('stack64',8192),('task0_stack',16384),('task1_stack',16384)):
        low,high=symbols[name],symbols[name+'_top']
        bss=images[0]['sections']['.bss']
        require(high-low==size and low%16==0 and high%16==0 and
                bss['address']<=low<high<=bss['address']+bss['size'], 'fixed stack allocation differs')
        capacities[name]=dict(base=low,top=high,bytes=size)
    raw_irq_prefix=40+120+8
    irq_bound=raw_irq_prefix+callback['bytes']
    # Task diagnostic abort can PUSH one qword before CLI. Conservatively allow
    # that qword and up to eight bytes of alignment loss before a timer entry.
    task_local=max(t['local_bytes'] for t in tasks.values())
    task_irq_envelope=irq_bound+task_local+((-task_local)%16)
    require(boot['bytes']<=8192 and task_irq_envelope<=16384, 'linked caller exceeds fixed stack capacity')
    timer_eoi=native.function(symbols['f4'])
    require(native.handoff_sites=={switch}, 'terminal handoff inventory differs')
    require({p:identity(p) for p in before}==before, 'linked proof inputs changed')
    return dict(schema='heptakernel.owner-current-frame-linked-stack.v1',
        status='FROZEN_CALLER_LINKED_STACK_BOUNDS_ESTABLISHED',inputs=before,
        objects=objects,relocated_caller_sections=caller_binding,
        bootstrap32=dict(bytes=len(prefix),sha256=hashlib.sha256(prefix).hexdigest(),stack_bytes=0),
        bootstrap64_setup=dict(bytes=len(setup),hex=setup.hex()),capacities=capacities,
        bootstrap=boot,irq_callback=callback,tasks=tasks,
        timer_eoi=dict(symbol='f4',**timer_eoi,including_external_call_bytes=8+timer_eoi['bytes']),
        initial_restore=native.function(symbols['hia_restore_frame']),
        native_functions=sorted(native.functions.values(),key=lambda r:r['start']),
        native_reachable_instructions=len(native.decoded_reachable),
        synchronous_trap_sites=sorted(native.trap_sites),
        bounds=dict(bootstrap_bytes=boot['bytes'],bootstrap_spare_bytes=8192-boot['bytes'],
            ordinary_task_irq_bytes=irq_bound,ordinary_task_irq_spare_bytes=16384-irq_bound,
            task_diagnostic_local_bytes=task_local,
            task_irq_including_diagnostic_alignment_bytes=task_irq_envelope,
            task_irq_including_diagnostic_spare_bytes=16384-task_irq_envelope,
            raw_irq_hardware_bytes=40,raw_irq_saved_gpr_bytes=120,raw_irq_callback_call_bytes=8),
        assumptions=['One BSP; the exact fixed task loops and the bound raw IRQ gate/callback',
            'Ordinary maskable interrupt admission and hardware-frame geometry as externally observed',
            'No nested fault/NMI/SMI or concurrent CPU stack use; emitted UD2 paths terminate this synchronous proof',
            'The native memory/ownership contracts continue to govern arbitrary pointers and frame lifetimes'],
        linked_images_bound=2,all_inputs_reread=True,target_executions=0,guest_executions=0,
        complete_runtime_stack_qualified=False,whole_linux_acceptance='HOLD')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path,required=True)
    parser.add_argument('--checker-root',type=Path,required=True)
    parser.add_argument('--inspector',type=Path,default=Path(__file__).with_name('inspect_x86_owner_current_frame_stack.py'))
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=prove(args.build_report,args.checker_root,args.inspector)
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps(dict(status=result['status'],bounds=result['bounds'],report=identity(args.output)),sort_keys=True))


if __name__=='__main__':
    main()
