#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact contiguous context inputs for the separate single-dispatch CPL3 fixture."""
from __future__ import annotations
from pathlib import Path
import sys
if not __debug__ or sys.flags.optimize:
    raise SystemExit('CPL3 transport requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_cpl3_build as base
import author_ext2_dir_whole_call_dispatch_v1_cpl3_fixture as author
import author_ext2_dir_whole_call_dispatch_v1 as dispatcher_author

SYSTEM=base.SYSTEM
SYSTEM_BYTES=base.SYSTEM_BYTES
RAW=SYSTEM+SYSTEM_BYTES
RAW_BYTES=base.RAW_BYTES
CONTEXT_BYTES=SYSTEM_BYTES+RAW_BYTES
GUARD=base.GUARD
DISPATCH='native_ext2_dir_whole_call_dispatch_v1'
ENTRY_LABELS={0:'snapshot',1:'fd_init',2:'fd_open',3:'fd_dispatch',
              4:'dispatch',9:'syscall_start',10:'initial_iret'}

def root_specs(case):
    original=base.root_specs(case)
    assert original[:2]==[('raw',base.RAW-GUARD,RAW_BYTES+2*GUARD),
                          ('system',SYSTEM-GUARD,SYSTEM_BYTES+2*GUARD)]
    return [('context',SYSTEM-GUARD,CONTEXT_BYTES+2*GUARD),*original[2:]]

def context_bytes(case):
    assert len(case['system'])==SYSTEM_BYTES and len(case['raw'])==RAW_BYTES
    return b'\xa1'*GUARD+case['system']+case['raw']+b'\x93'*GUARD

def split_context(seen,expected):
    assert len(seen)==CONTEXT_BYTES+2*GUARD and seen==context_bytes(expected)
    return dict(system=seen[GUARD:GUARD+SYSTEM_BYTES],
                raw=seen[GUARD+SYSTEM_BYTES:-GUARD])

def write_case(directory,case):
    """Reuse canonical identical stimuli; replace only the two guarded roots."""
    previous=base.write_case(directory,case)
    old=base.root_specs(case);roots=root_specs(case)
    (directory/'raw.bin').unlink();(directory/'system.bin').unlink()
    (directory/'context.bin').write_bytes(context_bytes(case))
    constants=dict(previous['constants'],ROOT_COUNT=len(roots),
        ROOT_DUMP_BYTES=sum(n for _,_,n in roots))
    assert constants['ROOT_COUNT']==previous['constants']['ROOT_COUNT']-1
    assert constants['ROOT_DUMP_BYTES']==previous['constants']['ROOT_DUMP_BYTES']-2*GUARD
    (directory/'case.inc').write_text(''.join('.set '+k+','+str(v)+'\n' for k,v in constants.items()))
    payload=directory/'payloads.inc';text=payload.read_text()
    old_rows=''.join('.quad %d,%d\n'%(a,n) for _,a,n in old[:2])
    new_row='.quad %d,%d\n'%roots[0][1:]
    text=author.replace_once(text,'observed_roots:\n'+old_rows,'observed_roots:\n'+new_row)
    text=author.replace_once(text,'.section .system,"aw",@progbits\n.incbin "system.bin"\n'
        '.section .raw,"aw",@progbits\n.incbin "raw.bin"\n',
        '.section .context,"aw",@progbits\n.incbin "context.bin"\n')
    payload.write_text(text)
    names=[n for n in previous['input_files'] if n not in ('system.bin','raw.bin')]
    names.append('context.bin')
    return dict(constants=constants,roots=[dict(name=n,address=a,bytes=s) for n,a,s in roots],
        input_files={name:base.identity(directory/name) for name in names})

def source_paths():
    return sorted(set(base.source_paths()) | {Path(__file__).resolve(),Path(author.__file__).resolve(),
        author.OUTPUT,author.LINKER,dispatcher_author.SOURCE,dispatcher_author.ABI})

def inspect_relocatable(path,case):
    parsed=base.common.elf(Path(path).read_bytes())
    sections=parsed['sections'];text=sections['.text.boot']['data']
    native_sites={'snapshot':'native_ext2_snapshot','fd_init':'native_ext2_dir_fd_init',
        'fd_open':'native_ext2_dir_fd_open','fd_dispatch':'native_ext2_dir_fd_dispatch',
        'dispatch':DISPATCH,'syscall_start':'native_disk_init_syscall_start',
        'initial_iret':'native_dir_cpl3_iret'}
    for label,target in native_sites.items():
        site=parsed['symbols'][label+'_call_site']['value']
        assert parsed['symbols'][label+'_return_site']['value']==site+5
        assert text[site:site+5]==b'\xe8\0\0\0\0'
        matches=[]
        for section in sections.values():
            if section['name']!='.rela.text.boot':continue
            import struct
            for i in range(0,section['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',section['data'],i)
                if offset==site+1:matches.append((parsed['records'][info>>32]['name'],info&0xffffffff,addend))
        assert matches==[(target,4,-4)],(label,matches)
    import struct
    loads=b''.join(opcode+struct.pack('<I',value) for opcode,value in (
        (b'\xbf',base.IMAGE),(b'\xbe',len(case['image'])),(b'\xba',SYSTEM),
        (b'\xb9',CONTEXT_BYTES),(b'\x41\xb8',base.OWNER),(b'\x41\xb9',base.OWNER_BYTES)))
    address=parsed['symbols']['dispatch_arguments']['value']
    assert text[address:address+len(loads)]==loads, 'wrong six-word dispatcher ABI'
    direct_external=[]
    for section in sections.values():
        if section['name']!='.rela.text.boot':continue
        for i in range(0,section['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',section['data'],i)
            if info&0xffffffff==4 and 0<offset<len(text) and text[offset-1]==0xe8:
                direct_external.append(parsed['records'][info>>32]['name'])
    assert sorted(direct_external)==sorted(native_sites.values()),'unexpected external call'
    # Bind every external direct CALL from the actual observer object, not only the known labels.
    undefined={r['name'] for r in parsed['records'] if r['section']==0 and r['name']}
    forbidden={'native_ext2_dir_whole_call_begin','native_ext2_dir_whole_call_copy',
               'native_ext2_dir_owned_probe','native_ext2_dir_owned_replay'}
    assert forbidden.isdisjoint(undefined)
    assert set(native_sites.values())<=undefined
    assert sections['.context']['data']==context_bytes(case) and sections['.context']['size']==CONTEXT_BYTES+2*GUARD
    assert '.raw' not in sections and '.system' not in sections
    return dict(native_sites=native_sites,context_bytes=sections['.context']['size'],
        original_stage_entries_absent=True,one_direct_dispatch_site=True,six_word_arguments_bound=True)
