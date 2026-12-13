#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent explicit-offset semantics over the word-at-a-time vector importer."""
from disk_init_owned_iovec_model import Pages,Import,import_vectors,PAGE,SIGNED_MAX,U64


def operate(model,writing,fd,memory,pointer,count,offset):
    """Predict one preadv/pwritev result without native plans or scalar outputs."""
    offset&=U64
    facts=dict(imported=None,target=0,copied=0,fragments=[],sparse_fault=False)
    if offset>SIGNED_MAX:return -22,facts
    fd&=0xffffffff
    if fd>=8 or model.fds[fd][1] is None:return -9,facts
    descriptor=model.ofds[model.fds[fd][1]]
    if not descriptor[3]&(2 if writing else 1):return -9,facts
    imported=import_vectors(memory,pointer,count);facts['imported']=imported
    if imported.total<=0:return imported.total,facts
    if imported.total>SIGNED_MAX-offset:return -22,facts
    inode=model.inodes[descriptor[1]]
    position=inode[1] if writing and descriptor[4] else offset
    target=min(imported.total,max(0,(PAGE if writing else inode[1])-position))
    facts['target']=target
    if not target:return (-28 if writing else 0),facts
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
    # Publication is explicit here; the shared OFD graph is never edited.
    if writing and (copied or position>inode[1]):
        if position>inode[1]:inode[2][inode[1]:position]=bytes(position-inode[1])
        inode[2][position:position+copied]=gathered
        inode[0]+=1;inode[1]=max(inode[1],position+copied)
        facts['sparse_fault']=copied==0
    return (copied if copied else -14),facts
