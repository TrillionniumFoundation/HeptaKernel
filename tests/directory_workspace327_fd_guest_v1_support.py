#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete 21-object bindings and separate original/directory stack proofs."""
from __future__ import annotations
import struct
from pathlib import Path
import directory_workspace327_owner_v2_adoption_build as adoption
import directory_workspace327_lease_guest_v1_support as original
import ext2_dir_fd_owner_guest_support as directory
from test_guest_workspace_activation import atomic_projection
stack,elf,sha=adoption.stack,adoption.elf,adoption.sha

def boot_source(image,canonical):
    source=(adoption.ROOT/'arch/x86_64/directory_workspace327_lease_guest_v1.S').read_text()
    old=' guest_return:\n    movb $10,%al'
    new=(' guest_return:\n    movq $directory_stack_top,%rsp\n'
         '.global directory_guest_call\n directory_guest_call:\n'
         '    call directory327_fd_main\n'
         '.global directory_guest_return\n directory_guest_return:\n    movb $10,%al')
    assert source.count(old)==1
    result=source.replace(old,new,1)
    assert result.replace(new,old,1)==source
    import json
    return result+('\n.pushsection .rodata,"a"\n.balign 64\n'
       '.global directory_image,directory_image_end,directory_canonical\n'
       'directory_image:\n.incbin '+json.dumps(str(image))+'\n'
       'directory_image_end:\n.balign 64\ndirectory_canonical:\n.incbin '+
       json.dumps(str(canonical))+'\n.popsection\n')

def bind_objects(base,objects,image):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    rows={};spans=[];metadata=[]
    targets=[]
    for role in adoption.LINK_ORDER:
        row=base['objects'][role]
        adoption.inspect_object(row,role)
        targets.append((role,Path(row['path']),adoption.ROLE_EXPORTS[role],
          adoption.ROLE_EXPORTS[role],adoption.ROLE_IMPORT_SITES.get(role,[]),True))
    for role in directory.ORDINARY:
        row=objects[role];path=Path(row['object']['path'])
        binding=directory.owner_object(path) if role=='owner' else directory.original.ordinary_object(path.read_bytes(),role)
        assert binding==row['binding']
        exports=directory.ENTRIES if role=='owner' else (directory.original.EXPORTS[role],)
        targets.append(('fd_'+role,path,exports,exports,[r['symbol'] for r in binding['relocations']],True))
    for role,row in base['privileged_objects'].items():
        adoption.inspect_kernel(row)
        targets.append((role,Path(row['path']),('f0',),(adoption.KERNEL_EXPORTS[role],),[],False))
    for role,path,exports,names,wanted,ordinary in targets:
        source=elf(path.read_bytes());section=source['sections']['.text']
        bases={symbols[b]-source['symbols'][a]['value'] for a,b in zip(exports,names,strict=True)}
        assert len(bases)==1;start=bases.pop()
        expected=bytearray(section['data']);rels=[]
        relocation=source['sections'].get('.rela.text',dict(data=b'',size=0))
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4
            assert expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            name=source['records'][info>>32]['name'];destination=symbols[name]
            displacement=destination+addend-start-offset
            struct.pack_into('<i',expected,offset,displacement)
            rels.append(dict(offset=offset,name=name,target=destination,displacement=displacement))
        assert sorted(r['name'] for r in rels)==sorted(wanted)
        at=start-text['address'];assert 0<=at and at+len(expected)<=text['size']
        assert text['data'][at:at+len(expected)]==expected,(role,'complete text binding')
        spans.append((start,start+len(expected)))
        rows[role]=dict(start=start,end=start+len(expected),bytes=len(expected),
           original_sha256=sha(section['data']),linked_sha256=sha(expected),relocations=rels,
           exports={name:symbols[name] for name in names})
        if ordinary:metadata.append(source['sections']['.hia.abi']['data'])
    spans.sort();assert len(rows)==21
    assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
    assert sum(len(rows[r]['relocations']) for r in adoption.LINK_ORDER)==13
    assert sum(len(rows['fd_'+r]['relocations']) for r in directory.ORDINARY)==5
    assert not any(s['type'] in (4,9) and s['size'] for s in parsed['sections'].values())
    assert not {n for n,r in parsed['symbols'].items() if n and not r['section']}
    actual=parsed['sections']['.hia.abi']['data']
    assert actual==b''.join(metadata)
    return dict(objects=rows,full_text_binding=True,ordinary_relocations=18,
      ordinary_objects=18,privileged_objects=3,original_ordinary_metadata_sha256=sha(actual),
      privileged_host_loads=0,complete_original_object_texts_preserved=True)

def prove_stack(image,binding,decoder):
    parsed=elf(Path(image).read_bytes());text=parsed['sections']['.text']
    symbols={n:r['value'] for n,r in parsed['symbols'].items()}
    decoded=stack.decode(text['data'],text['address'],decoder);modeled=dict(decoded);atomics=[]
    spans=[(r['start'],r['end']) for r in binding['objects'].values()]
    for address,i in decoded.items():
        if i.operation=='lock':
            assert sum(a<=address<b for a,b in spans)==1
            modeled[address]=atomic_projection(i);atomics.append(dict(address=address,raw=i.raw.hex()))
    native=stack.Analyzer(modeled,spans,symbols,-1,262144)
    exports={n:a for r in binding['objects'].values() for n,a in r['exports'].items()}
    native_rows={n:native.function(address) for n,address in exports.items()}
    functions={r['value']:(n,r['size']) for n,r in parsed['symbols'].items()
      if r['info']&15==2 and r['size'] and r['section']==text['index'] and not any(a<=r['value']<b for a,b in spans)}
    caller=original.TransportStack(modeled,symbols,functions,native)
    phases={}
    for name,entry,call_label,return_label,bottom,top,capacity in (
       ('original','directory327_guest_main','guest_call','guest_return','stack_bottom','stack_top',65536),
       ('directory','directory327_fd_main','directory_guest_call','directory_guest_return',
        'directory_stack_bottom','directory_stack_top',262144)):
        row=caller.analyze(symbols[entry]);call=decoded[symbols[call_label]]
        assert stack.direct_target(call)==symbols[entry] and call.following==symbols[return_label]
        bound=row['bytes']+8;required=3*bound+4096
        assert required<=capacity,(name,bound,required,capacity)
        assert symbols[top]-symbols[bottom]==capacity
        phases[name]=dict(complete_caller_bytes=bound,required_stack_bytes=required,
            capacity=capacity,capacity_multiple=3,reserve=4096)
    assert sum(c['target']=='intentional-NX-fetch-only' for f in caller.cache.values() for c in f['calls'])==1
    return dict(status='PASS',phases=phases,complete_native_exports=native_rows,
       transport_functions={str(k):v for k,v in sorted(caller.cache.items())},
       native_function_count=len(native.functions),atomic_sites=atomics,
       original_native_analyzer=adoption.identity(Path(stack.__file__)),
       original_transport_analyzer=adoption.identity(Path(original.__file__)),
       original_65536_stack_policy_preserved=True,all_normal_subject_calls_direct=True,
       intentional_nx_indirect_call_count=1,hardware_fault_frame_and_handler_bytes=64,
       interrupts_masked_bsp_only=True,default_runtime_four_stacks_qualified=False)

def admit_union(out,base,objects,core):
    out.mkdir()
    rows=[Path(base['objects'][r]['path']) for r in adoption.LINK_ORDER]
    rows += [Path(objects[r]['object']['path']) for r in directory.ORDINARY]
    hashes=[sha(p.read_bytes()) for p in rows]
    with adoption.unified.sealed_objects(rows,hashes) as sealed:
        library,gate,receipt=adoption.unified.load_unified_gate(out,Path(core))
        assert receipt['object_capacity']==24 and receipt['output_bytes']==256
        payload=adoption.unified.bundle(sealed['payloads'])
        code,result,workspace=adoption.unified.gate_call(gate,payload)
        assert code==0 and result[:8]==b'HIALVO01'
        assert struct.unpack_from('<3Q',result,8)==(18,45,18)
        order=list(struct.unpack_from('<18Q',result,32));assert sorted(order)==list(range(18))
        assert result[176:]==bytes(80)
        providers={};imports=[]
        for index,path in enumerate(rows):
            records=adoption.abi_records(path)
            for r in records:
                if r['kind']==2:
                    assert r['name'] not in providers;providers[r['name']]=index
                else:imports.append((index,r['name']))
        assert all(order.index(providers[name])<order.index(i) for i,name in imports)
        for name,raw in [('bundle.bin',payload),('gate-output.bin',result),('gate-workspace.bin',workspace)]:
            (out/name).write_bytes(raw)
        adoption.unified.verify_originals(rows,sealed['payloads'])
    return dict(status='PASS',code=code,objects=18,records=45,relocations=18,order=order,
        gate=receipt,bundle_sha256=sha(payload),output_sha256=sha(result),
        workspace_sha256=sha(workspace),actual_native_gate_calls=1,
        subject_host_calls=0,privileged_objects_outside_ordinary_gate=True)
