#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Retain strict ELF section parsing and expose true static-symbol indices.

The original disk observer omits unnamed symbols from its name dictionary.
Relocation indices instead address every entry, including null and unnamed
SECTION symbols. No dictionary iteration order is used to recover those indices.
"""
from __future__ import annotations
from pathlib import Path
import struct,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Exec ELF binding requires assertions')
import virtio_blk_legacy_support as original

def source_paths():
    return {Path(__file__).resolve(),Path(original.__file__).resolve()}

def elf(raw):
    parsed=original.elf(raw)
    sections=parsed['sections'];indexed={row['index']:row for row in sections.values()}
    assert len(indexed)==len(sections) and set(indexed)==set(range(len(indexed)))
    tables=[row for row in sections.values() if row['type']==2]
    assert len(tables)==1 and tables[0]['name']=='.symtab'
    table=tables[0];assert table is sections['.symtab']
    stride=24 if parsed['bits']==64 else 16
    assert table['stride']==stride and table['size']>=stride and table['size']%stride==0
    assert len(table['data'])==table['size']
    assert 0<table['link']<len(indexed)
    strings=indexed[table['link']]
    assert strings['type']==3 and strings['name']=='.strtab' and strings is sections['.strtab']
    names=strings['data'];assert names and names[0]==0 and names[-1]==0 and len(names)==strings['size']
    records=[];named={}
    for offset in range(0,table['size'],stride):
        if parsed['bits']==64:
            name_at,info,other,section,value,size=struct.unpack_from('<IBBHQQ',table['data'],offset)
        else:
            name_at,value,size,info,other,section=struct.unpack_from('<IIIBBH',table['data'],offset)
        assert name_at<len(names)
        end=names.find(b'\0',name_at);assert end>=name_at
        name=names[name_at:end].decode()
        assert section<len(indexed) or section in (0xfff1,0xfff2)
        row=dict(name=name,info=info,other=other,section=section,value=value,size=size)
        records.append(row)
        if name:
            assert name not in named;named[name]=row
    assert records[0]==dict(name='',info=0,other=0,section=0,value=0,size=0)
    assert 0<table['info']<=len(records)
    assert all(row['info']>>4==0 for row in records[:table['info']])
    assert all(row['info']>>4 in (1,2) for row in records[table['info']:])
    assert named==parsed['symbols']
    rel=sections.get('.rela.text')
    if rel is not None:
        assert parsed['bits']==64 and rel['type']==4 and rel['stride']==24
        assert rel['size']%24==0 and len(rel['data'])==rel['size']
        assert rel['link']==table['index'] and rel['info']==sections['.text']['index']
    return dict(parsed,records=records,symbol_table_index=table['index'])

def undefined_target(parsed,info):
    """Resolve the exact ELF64 relocation symbol and require an undefined FUNC."""
    assert parsed['bits']==64 and parsed['machine']==62
    rel=parsed['sections']['.rela.text']
    assert rel['type']==4 and rel['link']==parsed['symbol_table_index']
    assert rel['info']==parsed['sections']['.text']['index']
    assert info&0xffffffff==4
    index=info>>32
    assert 0<index<len(parsed['records'])
    row=parsed['records'][index]
    assert row['name'] and (row['info'],row['other'],row['section'],row['value'],row['size'])==(18,0,0,0,0)
    assert parsed['symbols'][row['name']]==row
    return row['name']
