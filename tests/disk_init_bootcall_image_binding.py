#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Version-one explicit bootcall metadata composition for native runtime images.

This observer is outside the compiler's locked source closure. It retains the
released single-object inspector and requires an independently authored, ordered
bootcall inventory plus the exact complete native-object link order. Unknown
extra bootcall objects are rejected, never automatically admitted. It is not a
native mixed-profile prelink gate or proof of privileged physical authority.
"""
from __future__ import annotations
import hashlib,json,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Bootcall image composition requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import bootcall_contract as contract
import hia_link_scalar_support as object_format
SCHEMA='heptakernel.disk-init-bootcall-image-binding.v1'
INVENTORY_SCHEMA='heptakernel.disk-init-bootcall-image-inventory.v1'
sha=lambda raw:hashlib.sha256(raw).hexdigest()

def source_paths():
    return {Path(__file__).resolve(),Path(contract.__file__).resolve(),Path(object_format.__file__).resolve()}

def signatures(rows):
    assert isinstance(rows,dict)
    result={}
    for name,value in sorted(rows.items()):
        assert isinstance(name,str) and name and isinstance(value,(tuple,list)) and len(value)==4
        params,result_type,effects,calls=value
        assert isinstance(params,(tuple,list)) and all(type(v) is int for v in params)
        assert all(type(v) is int for v in (result_type,effects,calls))
        result[name]=[list(params),result_type,effects,calls]
    return result

def specification(path,digest,*,imports,exports):
    """Signatures come from a component's authored verifier, never its object."""
    path=str(Path(path).resolve())
    assert isinstance(digest,str) and len(digest)==64 and all(c in '0123456789abcdef' for c in digest)
    return dict(path=path,object_sha256=digest,imports=signatures(imports),exports=signatures(exports))

def inventory(native_paths,native_hashes,bootcall_objects):
    assert len(native_paths)==len(native_hashes)
    assert all(set(row)=={'path','object_sha256','imports','exports'} for row in bootcall_objects)
    result=dict(schema=INVENTORY_SCHEMA,
        native_objects=[dict(path=str(Path(path).resolve()),object_sha256=digest)
            for path,digest in zip(native_paths,native_hashes,strict=True)],
        bootcall_objects=[specification(row['path'],row['object_sha256'],
            imports=row['imports'],exports=row['exports']) for row in bootcall_objects])
    verify_inventory(result)
    return result

def _read_inventory(value):
    assert set(value)=={'schema','native_objects','bootcall_objects'} and value['schema']==INVENTORY_SCHEMA
    native=value['native_objects'];declared=value['bootcall_objects']
    assert isinstance(native,list) and isinstance(declared,list) and native and declared
    assert len({row['path'] for row in native})==len(native)
    assert len({row['path'] for row in declared})==len(declared)
    paths=[];parsed={};raws={};found=[];owners={}
    for row in native:
        assert set(row)=={'path','object_sha256'}
        path=row['path'];assert path==str(Path(path).resolve())
        raw=Path(path).read_bytes();assert sha(raw)==row['object_sha256']
        obj=object_format.elf(raw)
        assert struct.unpack_from('<HHI',raw,16)==(1,62,1)
        section=obj['sections']['.text']
        assert section['type']==1 and section['flags']&6==6 and section['size']==len(section['data'])>0
        exports={name:s for name,s in obj['symbols'].items() if s['info']==18 and s['section']==section['index']}
        assert exports
        for name in exports:
            assert name not in owners,('duplicate native export',name)
            owners[name]=path
        paths.append(path);parsed[path]=obj;raws[path]=raw
        if contract.SECTION in obj['sections']:
            found.append(dict(path=path,object_sha256=row['object_sha256']))
    assert found==[{key:row[key] for key in ('path','object_sha256')} for row in declared], \
        'declared bootcall inventory differs from actual complete native link order'
    inspected={}
    for row in declared:
        assert row==specification(row['path'],row['object_sha256'],imports=row['imports'],exports=row['exports'])
        assert set(row)=={'path','object_sha256','imports','exports'} and row['exports']
        imports={name:(list(s[0]),s[1],s[2],s[3]) for name,s in row['imports'].items()}
        exports={name:(list(s[0]),s[1],s[2],s[3]) for name,s in row['exports'].items()}
        inspected[row['path']]=contract.inspect_object(raws[row['path']],imports=imports,exports=exports)
        assert all(name in owners and owners[name]!=row['path'] for name in imports)
        assert all(owners[name]==row['path'] for name in exports)
    return paths,parsed,raws,inspected,owners

def verify_inventory(value):
    _read_inventory(value)
    return value

def _metadata_section(raw):
    """Read the actual section header in either ELF container encoding."""
    assert raw[:4]==b'\x7fELF' and raw[5]==1
    if raw[4]==2:
        bits=64;at=struct.unpack_from('<Q',raw,40)[0]
        stride,count,names=struct.unpack_from('<HHH',raw,58);fmt='<IIQQQQIIQQ'
        assert stride==64
    else:
        assert raw[4]==1
        bits=32;at=struct.unpack_from('<I',raw,32)[0]
        stride,count,names=struct.unpack_from('<HHH',raw,46);fmt='<10I'
        assert stride==40
    assert count>0 and names<count and at+count*stride<=len(raw)
    rows=[struct.unpack_from(fmt,raw,at+i*stride) for i in range(count)]
    strings=raw[rows[names][4]:rows[names][4]+rows[names][5]]
    matches=[]
    for index,row in enumerate(rows):
        name=strings[row[0]:].split(b'\0',1)[0].decode()
        if name==contract.SECTION:matches.append((index,row))
    assert len(matches)==1
    index,row=matches[0]
    assert (row[1],row[2],row[3],row[8])==(1,0,0,8)
    assert row[4]%8==0 and row[4]+row[5]<=len(raw)
    return dict(bits=bits,index=index,type=row[1],flags=row[2],address=row[3],
        offset=row[4],size=row[5],alignment=row[8],data=raw[row[4]:row[4]+row[5]])

def linked_binding(value,path,*,image_parser):
    """Bind exact metadata concatenation and all declared native object texts."""
    paths,objects,raws,inspected,owners=_read_inventory(value)
    raw=Path(path).read_bytes();final=image_parser(raw);metadata=_metadata_section(raw)
    assert final['bits']==metadata['bits']
    final_metadata=final['sections'][contract.SECTION]
    for key in ('type','flags','address','offset','size','data'):
        assert final_metadata[key]==metadata[key],key
    expected=bytearray();layout=[]
    for row in value['bootcall_objects']:
        section=objects[row['path']]['sections'][contract.SECTION]
        assert section['alignment']==8 and section['size']==len(section['data'])
        aligned=(len(expected)+7)//8*8;padding=aligned-len(expected)
        # Every v1 document is 32+320*n bytes, so no inter-object gap is allowed.
        assert section['size']%8==0 and padding==0
        expected.extend(bytes(padding));offset=len(expected);expected.extend(section['data'])
        layout.append(dict(path=row['path'],object_sha256=row['object_sha256'],
            native_index=paths.index(row['path']),offset=offset,bytes=section['size'],
            sha256=sha(section['data']),alignment=8,padding_before=padding))
    assert metadata['data']==bytes(expected), 'missing, extra, reordered or changed bootcall metadata'
    bindings=[];intervals=[]
    for path in paths:
        obj=objects[path];section=obj['sections']['.text']
        exports={name:s for name,s in obj['symbols'].items() if s['info']==18 and s['section']==section['index']}
        for name,symbol in exports.items():
            bound=final['symbols'][name]
            assert (bound['info'],bound['other'],bound['size'])==(symbol['info'],symbol['other'],symbol['size'])
            assert bound['section']==final['sections']['.text']['index']
        bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1
        base=bases.pop();wanted=bytearray(section['data']);calls=[]
        relocation=obj['sections'].get('.rela.text',dict(size=0,data=b''))
        assert all(not s['size'] or name=='.rela.text' for name,s in obj['sections'].items() if s['type'] in (4,9))
        assert relocation['size']%24==0
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted)
            assert wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4)
            target=obj['records'][info>>32]['name'];assert target in owners
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31)
            struct.pack_into('<i',wanted,offset,displacement)
            calls.append(dict(offset=offset,target=target,provider_path=owners[target],
                address=destination,displacement=displacement))
        text=final['sections']['.text'];offset=base-text['address']
        assert offset>=0 and text['data'][offset:offset+len(wanted)]==wanted
        intervals.append((base,base+len(wanted)))
        bindings.append(dict(path=path,object_sha256=sha(raws[path]),text_base=base,text_bytes=len(wanted),
            original_text_sha256=sha(section['data']),loaded_text_sha256=sha(wanted),
            exports={name:final['symbols'][name]['value'] for name in exports},relocations=calls))
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    assert all(sha(Path(path).read_bytes())==sha(raws[path]) for path in paths)
    return dict(schema=SCHEMA,image_bits=metadata['bits'],metadata_section=contract.SECTION,
        metadata_magic=contract.MAGIC.decode(),contract=contract.CONTRACT,
        inventory_sha256=sha(json.dumps(value,sort_keys=True,separators=(',',':')).encode()),
        native_object_count=len(paths),bootcall_object_count=len(value['bootcall_objects']),
        metadata_bytes=len(expected),metadata_sha256=sha(expected),metadata_layout=layout,
        native_text=bindings,bootcall_contracts=inspected,
        exact_explicit_inventory=True,complete_native_link_order_checked=True,
        all_metadata_bytes_and_native_text_bound=True,all_native_text_intervals_disjoint=True,
        automatic_extra_object_admission=False,native_mixed_prelink_gate=False,
        physical_authority_proved=False,privileged_terminal_executions=0)
