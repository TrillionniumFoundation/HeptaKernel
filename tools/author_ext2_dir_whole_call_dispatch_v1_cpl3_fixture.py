#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive a distinct single-dispatch CPL3 transport from the frozen baseline."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
FIXTURES=ROOT/'tests/fixtures'
BASE=FIXTURES/'ext2_dir_whole_call_cpl3.S'
BASE_LINKER=FIXTURES/'ext2_dir_whole_call_cpl3.ld'
OUTPUT=FIXTURES/'ext2_dir_whole_call_dispatch_v1_cpl3.S'
LINKER=FIXTURES/'ext2_dir_whole_call_dispatch_v1_cpl3.ld'
BASE_SHA='7bd034bdad59902bbe28bb282ba4d197e2484412bcf4effcb2c69d46147d7fbb'
LINKER_SHA='5367aa3466058260b244639a2345e1028cdb38d5ca5130843b62c27310be581c'

def digest(raw):return hashlib.sha256(raw).hexdigest()

def replace_once(text,old,new):
    assert text.count(old)==1,('ambiguous predecessor transport',old)
    return text.replace(old,new)

def derive(source,linker):
    assert digest(source)==BASE_SHA and digest(linker)==LINKER_SHA
    text=source.decode()
    text=replace_once(text,'whole-call callback coordination and complete observations.',
        'one whole-call dispatch adapter and complete observations.')
    text=replace_once(text,'.set RAW_BASE,0x2f0000',
        '.set CONTEXT_BYTES,SYSTEM_BYTES+160\n.set RAW_BASE,SYSTEM_BASE+SYSTEM_BYTES')
    left=text.index('    movq $4,current_entry(%rip)\n',text.index('capture_callback:'))
    right=text.index('transaction_done:\n',left)
    # One direct HIA dispatch. No host stage selection or synthetic raw result.
    text=text[:left]+'''    movq $4,current_entry(%rip)
    call invoke
    call emit_record
    testq %rax,%rax
    jz transaction_done
    cmpq $3,%rax
    je stopped
    jmp fail64
'''+text[right:]
    left=text.index('    cmpq $5,%rax\n',text.index('invoke:\n'))
    right=text.index('call_owner:\n',left)
    text=text[:left]+'''    cmpq $4,%rax
    jne fail64
.global dispatch_arguments
dispatch_arguments:
    movl $IMAGE_BASE,%edi
    movl $IMAGE_BYTES,%esi
    movl $SYSTEM_BASE,%edx
    movl $CONTEXT_BYTES,%ecx
    movl $OWNER_BASE,%r8d
    movl $OWNER_BYTES,%r9d
    native_site dispatch,native_ext2_dir_whole_call_dispatch_v1
'''+text[right:]
    text=replace_once(text,'batch_index: .skip 8\n','')
    # Distinct trace magic and version prevent borrowing predecessor stage counts.
    for old,new in [('3130504143504344','3230504143504344'),
                    ('3130544552504344','3230544552504344'),
                    ('3130544553504344','3230544553504344'),
                    ('313054554f4f4344','323054554f4f4344'),
                    ('3130444e454f4344','3230444e454f4344')]:
        text=replace_once(text,old,new)
    for old,new in [('DCPCAP01','DCPCAP02'),('DCPRET01','DCPRET02'),
                    ('DCPSET01','DCPSET02'),('DCOOUT01','DCOOUT02'),
                    ('DCOEND01','DCOEND02')]:
        text=replace_once(text,old,new)
    assert text.count('movq $1,record+8(%rip)')==4
    text=text.replace('movq $1,record+8(%rip)','movq $2,record+8(%rip)')
    text=replace_once(text,'DIRWHOLECPL3_PASS','DIRDISPATCH1_PASS')
    assert len(b'DIRDISPATCH1_PASS\n')==18
    for old in ('native_ext2_dir_whole_call_begin','native_ext2_dir_whole_call_copy',
                'native_ext2_dir_owned_probe','native_ext2_dir_owned_replay','next_batch:'):
        assert old not in text
    l=linker.decode()
    l=replace_once(l,'''    .system : { *(.system) } :data
    ASSERT(SIZEOF(.system) == 122944, "guarded system extent")
    . = 0x2effe0;
    .raw : { *(.raw) } :data
    ASSERT(SIZEOF(.raw) == 224, "guarded raw160 extent")
''','''    .context : { *(.context) } :data
    ASSERT(SIZEOF(.context) == 123104, "guarded contiguous system/raw context extent")
''')
    return text.encode(),l.encode()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--check',action='store_true')
    args=parser.parse_args()
    source,linker=derive(BASE.read_bytes(),BASE_LINKER.read_bytes())
    for path,data in ((OUTPUT,source),(LINKER,linker)):
        if args.check:assert path.read_bytes()==data
        else:path.write_bytes(data)

if __name__=='__main__':main()
