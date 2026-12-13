#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent bounded RWF vector semantics over immutable word imports.

No native plan, generated HIA, or native result is consumed. The model keeps
the original selected position separate from a per-call append override and
edits persistent OFD state only after a positive sequential transfer. Resource
generation and execution-pin failures are explicit resident-owner policies.
"""
from disk_init_owned_iovec_model import Pages,Import,import_vectors,PAGE,SIGNED_MAX,U64

PIN_MAGIC=3544385981132393288


def operate(model,writing,fd,memory,pointer,count,offset,flags):
    offset&=U64;flags&=0xffffffff
    facts=dict(imported=None,target=0,copied=0,fragments=[],sparse_fault=False)
    current=offset==U64
    if not current and offset>SIGNED_MAX:return -22,facts
    fd&=0xffffffff
    if fd>=8 or model.fds[fd][1] is None:return -9,facts
    descriptor=model.ofds[model.fds[fd][1]]
    if not descriptor[3]&(2 if writing else 1):return -9,facts
    magic,epoch,active,version=getattr(model,'owned_pin',(PIN_MAGIC,1,0,0))
    if (magic!=PIN_MAGIC or not epoch or active>2 or
        version!=(model.inodes[active-1][0] if active else 0)):
        return -5,facts
    if active and any(row[1]==active-1 and row[3]&2 for row in model.ofds):
        return -5,facts
    imported=import_vectors(memory,pointer,count);facts['imported']=imported
    if imported.total<=0:return imported.total,facts
    selected=descriptor[2] if current else offset
    if selected>SIGNED_MAX or imported.total>SIGNED_MAX-selected:return -22,facts
    if flags&~0x1ff:return -95,facts
    if flags&0x30==0x30:return -22,facts
    if flags&0xc8:return -95,facts
    if current and descriptor[0]==U64:return -75,facts
    inode=model.inodes[descriptor[1]]
    append=bool(flags&0x10 or descriptor[4] and not flags&0x20)
    position=inode[1] if writing and append else selected
    target=min(imported.total,max(0,(PAGE if writing else inode[1])-position))
    facts['target']=target
    if not target:return (-28 if writing else 0),facts
    if writing and inode[0]==U64:return -5,facts
    staged=bytes(inode[2][position:position+target]) if not writing else b''
    gathered=bytearray();copied=0
    for address,length in imported.vectors:
        needed=min(length,target-copied)
        if not needed:continue
        if writing:
            part=memory.read_prefix(address,needed);gathered.extend(part);actual=len(part)
        else:actual=memory.write_prefix(address,staged[copied:copied+needed])
        facts['fragments'].append((address,needed,actual));copied+=actual
        if actual!=needed or copied==target:break
    facts['copied']=copied
    if writing and (copied or position>inode[1]):
        if position>inode[1]:inode[2][inode[1]:position]=bytes(position-inode[1])
        inode[2][position:position+copied]=gathered
        inode[0]+=1;inode[1]=max(inode[1],position+copied)
        facts['sparse_fault']=copied==0
    if copied and current:
        descriptor[0]+=1;descriptor[2]=position+copied
    return (copied if copied else -14),facts
