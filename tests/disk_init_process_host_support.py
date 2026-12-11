#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent process expectations over complete resident roots."""
from __future__ import annotations
import struct
import ext2_vfs_host_support as host
import usercopy_syscall_support as raw
import vfs_unified_dispatch_support as model_api

MASK=(1<<64)-1
PROCESS_AT=13680
IDENTITIES={39:1,186:1,110:0,102:0,104:0,107:0,108:0}


def words(*values):
    return struct.pack('<'+'Q'*len(values),*(value&MASK for value in values))


def qualify_process(execute,rng,report,captured):
    user=rng.randbytes(4096)
    # Identity needs neither an FD graph nor an addressed user-memory range.
    for nr,value in IDENTITIES.items():
        for high in (0,1<<32,0xffffffff00000000):
            registers={name:rng.getrandbits(64) for name in raw.SAVED_ORDER}
            registers['rax']=high|nr
            frame,saved=captured(registers)
            context=rng.randbytes(PROCESS_AT)+bytes(32)
            execute(f'identity-{nr}-{high:x}',frame,user,context,0,
                (frame[:112]+words(value)+frame[120:],user,
                 context[:13536]+saved+words(1,value)+bytes(32)))
            report['identity_calls']+=1
    # Complete FD/OFD cleanup, including independent descriptions and aliases.
    for layout in ('empty','shared','independent','mixed'):
        for nr in (60,231):
            for code in (0,1,255,256,257,-1,0x12345678abcdef42):
                model=host.imported_model(rng.randbytes(259),rng.randbytes(4096))
                if layout=='shared':
                    model.operate(0,1,1)
                    for _ in range(7):model.operate(1,0)
                elif layout=='independent':
                    for index in range(8):model.operate(0,1+index%2,1+index%3)
                elif layout=='mixed':
                    model.operate(0,1,3,1024,1);model.operate(1,0)
                    model.operate(0,2,1);model.operate(1,2);model.operate(0,1,1)
                    model.operate(7,0,19,0);model.operate(7,2,37,0)
                state=host.canonical(model)
                context=host.namespace()+rng.randbytes(224+4192)+state+rng.randbytes(144)+bytes(32)
                registers={name:rng.getrandbits(64) for name in raw.SAVED_ORDER}
                registers.update(rax=(rng.getrandbits(32)<<32)|nr,rdi=code)
                frame,saved=captured(registers)
                packet=bytearray(224)
                struct.pack_into('<Q',packet,0,436);struct.pack_into('<Q',packet,32,0xffffffff)
                value,packet,arena,after=model_api.model_result(model,bytes(packet),context[320:4512],state)
                assert value==0 and all(row[1] is None for row in model.fds+model.ofds)
                assert after[768:]==state[768:],'inode bytes and execution pin retained'
                expected_context=context[:96]+packet+arena+after+saved+bytes(16)+words(1,code&255,nr,0)
                actual=execute(f'exit-{layout}-{nr}-{code}',frame,user,context,16,(frame,user,expected_context))
                report['exit_calls']+=1
                again,_=captured(dict(registers,rax=39))
                execute('stopped-after-'+str(report['exit_calls']),again,user,actual[2],17,(again,user,actual[2]))
                report['stopped_refusals']+=1
    # Cleanup refusals never return to user space or publish partial FD changes.
    for defect in ('fd-generation','ofd-generation','references'):
        model=host.imported_model(b'alpha',b'beta');model.operate(0,1,1);model.operate(1,0)
        if defect=='fd-generation':model.fds[0][0]=MASK
        if defect=='ofd-generation':model.ofds[0][0]=MASK
        state=host.canonical(model)
        if defect=='references':
            malformed=bytearray(state);struct.pack_into('<Q',malformed,424,7);state=bytes(malformed)
        context=host.namespace()+rng.randbytes(224+4192)+state+rng.randbytes(144)+bytes(32)
        registers={name:0 for name in raw.SAVED_ORDER}
        registers.update(raw.SEEDS,rax=60,rdi=0x1234)
        frame,saved=captured(registers)
        result=(-5 if defect=='references' else -75)&MASK
        packet=bytearray(224)
        struct.pack_into('<Q',packet,0,436);struct.pack_into('<Q',packet,32,0xffffffff)
        arena=context[320:4416]+words(result)+bytes(88)
        expected_context=context[:96]+bytes(packet)+arena+state+saved+bytes(16)+words(2,0x34,60,result)
        actual=execute('cleanup-'+defect,frame,user,context,18,(frame,user,expected_context))
        report['cleanup_refusals']+=1
        execute('stopped-cleanup-'+defect,frame,user,actual[2],17,(frame,user,actual[2]))
        report['stopped_refusals']+=1
    for word in range(4):
        for value in (1,2,MASK):
            context=rng.randbytes(PROCESS_AT)+bytes(32)
            modified=bytearray(context)
            struct.pack_into('<Q',modified,PROCESS_AT+8*word,value);context=bytes(modified)
            execute(f'process-record-{word}-{value}',frame,user,context,17,(frame,user,context))
            report['stopped_refusals']+=1
