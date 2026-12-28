#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete-byte and bounded direct-call qualification of the isolated guest."""
from __future__ import annotations
import dataclasses,json,re,struct
from pathlib import Path
import directory_workspace327_owner_v2_adoption_build as adoption
from test_guest_workspace_activation import atomic_projection
stack,elf,sha=adoption.stack,adoption.elf,adoption.sha

def bind_objects(report,image):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()};rows={};spans=[]
    for role,row in [*report['objects'].items(),*report['privileged_objects'].items()]:
        source=elf(Path(row['path']).read_bytes());section=source['sections']['.text']
        exports=adoption.ROLE_EXPORTS[role] if role in report['objects'] else ('f0',)
        target_names=exports if role in report['objects'] else (adoption.KERNEL_EXPORTS[role],)
        bases={symbols[b]-source['symbols'][a]['value'] for a,b in zip(exports,target_names,strict=True)}
        assert len(bases)==1;start=bases.pop();expected=bytearray(section['data']);rels=[]
        relocation=source['sections'].get('.rela.text',dict(data=b'',size=0))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            name=source['records'][info>>32]['name'];destination=symbols[name]
            displacement=destination+addend-start-offset;struct.pack_into('<i',expected,offset,displacement)
            rels.append(dict(offset=offset,name=name,target=destination,displacement=displacement))
        assert sorted(x['name'] for x in rels)==sorted(adoption.ROLE_IMPORT_SITES.get(role,[]))
        at=start-text['address'];assert at>=0 and at+len(expected)<=text['size']
        assert text['data'][at:at+len(expected)]==expected,(role,'complete text binding')
        spans.append((start,start+len(expected)))
        rows[role]=dict(start=start,end=start+len(expected),bytes=len(expected),
          original_sha256=sha(section['data']),linked_sha256=sha(expected),relocations=rels,
          exports={name:symbols[name] for name in target_names})
    spans.sort();assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert sum(len(r['relocations']) for r in rows.values())==13
    assert not any(s['type'] in (4,9) and s['size'] for s in parsed['sections'].values())
    assert not {n for n,r in parsed['symbols'].items() if n and not r['section']}
    metadata=parsed['sections']['.hia.abi']['data']
    expected=b''.join(elf(Path(report['objects'][role]['path']).read_bytes())['sections']['.hia.abi']['data'] for role in adoption.LINK_ORDER)
    assert metadata==expected
    return dict(objects=rows,full_text_binding=True,ordinary_relocations=13,
                original_ordinary_metadata_sha256=sha(metadata),privileged_host_loads=0)

class TransportStack:
    """Small fail-closed stack model for the observed -O0 caller, never for HIA.

    HIA remains under the unmodified original Analyzer. Transport is admitted
    only within individual ELF function extents, with direct call targets and
    balanced frame slots on every returning path. A single exact CALL RDI is
    the separately bounded deliberate NX fetch probe.
    """
    def __init__(self,instructions,symbols,functions,native):
        self.ins=instructions;self.symbols=symbols;self.functions=functions
        self.native=native;self.cache={};self.active=set();self.calls=[]
    def analyze(self,start):
        if start in self.cache:return self.cache[start]
        assert start not in self.active,('recursive transport',start)
        self.active.add(start);name,size=self.functions[start];upper=start+size
        assert self.ins[start].raw==b'\x55' and self.ins[start+1].raw==b'\x48\x89\xe5',name
        todo=[(start,0,None,())];states={};maximum=0;returns=0;calls=[]
        while todo:
            address,debt,bp,saved=todo.pop();state=(debt,bp,saved)
            if address in states:assert states[address]==state,(name,address,'merge');continue
            assert start<=address<upper,(name,address,'branch escaped function')
            i=self.ins[address];assert i.following<=upper
            states[address]=state;op,args=i.operation,i.operands
            if op=='call':
                if i.raw==b'\xff\xd7':
                    assert name=='probe_nx' and args=='rdi'
                    bound=debt+8+64 # CALL return plus exact hardware/error/handler frame.
                    target='intentional-NX-fetch-only'
                else:
                    target=stack.direct_target(i)
                    if target in self.functions:child=self.analyze(target)
                    else:child=self.native.function(target)
                    bound=debt+8+child['bytes']
                assert (8-debt)%16==0,(name,address,'call alignment')
                maximum=max(maximum,bound);calls.append(dict(address=address,target=target,bound=bound))
            elif op in ('jmp',*stack.CONDITIONAL):
                target=stack.direct_target(i);todo.append((target,debt,bp,saved))
                if op=='jmp':continue
            elif op=='push':
                reg=stack.push_pop_register(i,True);assert reg!='rsp'
                debt+=8;saved=saved+((reg,debt),)
            elif op=='pushf':
                assert i.raw==b'\x9c';debt+=8;saved=saved+(('flags',debt),)
            elif op=='pop':
                reg=stack.push_pop_register(i,False)
                assert saved and saved[-1] in ((reg,debt),('flags',debt)),(name,address,'pop slot')
                if reg=='rbp':assert bp==debt==8;bp=None
                saved=saved[:-1];debt-=8
            elif op=='leave':
                assert i.raw==b'\xc9' and bp==8 and saved==(('rbp',8),),(name,address,debt,bp,saved)
                debt=0;bp=None;saved=()
            elif op=='ret':
                assert i.raw==b'\xc3' and debt==0 and bp is None and not saved
                returns+=1;continue
            elif op=='ud2':
                assert i.raw==b'\x0f\x0b';continue
            else:
                assert op in stack.ORDINARY|{'sti','movsx','movsxd','not','neg','cdqe'},(name,address,op,args)
                dest=args.split(',',1)[0]
                restore=re.fullmatch(r'(rbx|r12|r13|r14|r15),QWORD PTR \[rbp-0x([0-9a-f]+)\]',args)
                if op=='mov' and restore and bp is not None:
                    slot=(restore[1],bp+int(restore[2],16))
                    if slot in saved:saved=tuple(x for x in saved if x!=slot)
                if dest in stack.SP_NAMES:
                    assert dest=='rsp' and op in ('sub','add')
                    value=stack.immediate(args);debt+=value if op=='sub' else -value
                elif dest in stack.BP_NAMES:
                    assert op=='mov' and args=='rbp,rsp' and address==start+1 and debt==8
                    bp=debt
                stack._frame_access(i,debt,bp)
            assert 0<=debt<=65536 and (bp is None or debt>=bp)
            maximum=max(maximum,debt);todo.append((i.following,debt,bp,saved))
        result=dict(name=name,bytes=maximum,return_sites=returns,instructions=len(states),calls=calls)
        self.cache[start]=result;self.active.remove(start);return result

def prove_stack(image,binding,decoder):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoded=stack.decode(text['data'],text['address'],decoder);modeled=dict(decoded);atomics=[]
    spans=[(r['start'],r['end']) for r in binding['objects'].values()]
    for address,i in decoded.items():
        if i.operation=='lock':
            assert sum(a<=address<b for a,b in spans)==1
            modeled[address]=atomic_projection(i);atomics.append(dict(address=address,raw=i.raw.hex()))
    native=stack.Analyzer(modeled,spans,symbols,-1,65536)
    exports={n:address for r in binding['objects'].values() for n,address in r['exports'].items()}
    native_rows={n:native.function(address) for n,address in exports.items()}
    functions={r['value']:(n,r['size']) for n,r in parsed['symbols'].items()
      if r['info']&15==2 and r['size'] and r['section']==text['index'] and not any(a<=r['value']<b for a,b in spans)}
    caller=TransportStack(modeled,symbols,functions,native)
    entry=caller.analyze(symbols['directory327_guest_main'])
    # The bootstrap's exact single CALL starts at the original 16-byte-aligned
    # top; its 8-byte return address is included in this complete caller bound.
    call=decoded[symbols['guest_call']]
    assert stack.direct_target(call)==symbols['directory327_guest_main'] and call.following==symbols['guest_return']
    bound=entry['bytes']+8;required=3*bound+4096
    assert required<=65536,(bound,required)
    assert symbols['stack_top']-symbols['stack_bottom']==65536
    return dict(status='PASS',complete_caller_bytes=bound,required_stack_bytes=required,
       capacity=65536,capacity_multiple=3,reserve=4096,original_native_analyzer=adoption.identity(Path(stack.__file__)),
       complete_native_exports=native_rows,transport_functions={str(k):v for k,v in sorted(caller.cache.items())},
       native_function_count=len(native.functions),atomic_sites=atomics,
       intentional_nx_indirect_call_count=sum(c['target']=='intentional-NX-fetch-only' for f in caller.cache.values() for c in f['calls']),
       hardware_fault_frame_and_handler_bytes=64,interrupts_masked_bsp_only=True,
       all_normal_subject_calls_direct=True,default_runtime_four_stacks_qualified=False)
