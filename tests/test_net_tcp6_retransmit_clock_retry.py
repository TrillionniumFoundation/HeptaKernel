#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe real late PIT counts, bounded rearm exhaustion and pending refusal.

The control changes insert native port-I/O waits before the original clock_arm
count read. Its acceptance comparison and the production retry CFG remain the
same. The assembly observer never changes clock state or timer decisions.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_net_tcp6_retransmit_qemu as device
from net_ipv6_support import ROOT,CORE_SHA,sha,compile_subject

MODES=('one-late-active-window','eight-late-active-windows','pending-window')
HELPERS=r'''fn probe_count() -> (u64) effects(privilege,trap) entry(start)
block start()
  control:u16 = const() {"value":67}
  latch:u8 = const() {"value":0}
  _ = x86.io.out8(control,latch)
  counter:u16 = const() {"value":64}
  lower:u64 = x86.io.in8(counter)
  upper:u64 = x86.io.in8(counter)
  shift:u64 = const() {"value":8}
  high:u64 = int.shl.checked(upper,shift)
  count:u64 = bit.or(lower,high)
  ret(count)
end
fn probe_irr() -> (u64) effects(privilege) entry(start)
block start()
  master:u16 = const() {"value":32}
  select:u8 = const() {"value":10}
  _ = x86.io.out8(master,select)
  observed:u64 = x86.io.in8(master)
  restore:u8 = const() {"value":11}
  _ = x86.io.out8(master,restore)
  ret(observed)
end
fn probe_emit_word(start_value:u64) -> (u64) effects(privilege,trap) entry(start)
block start(start_value:u64)
  first:u64 = const() {"value":0}
  jump octet(start_value,first)
block octet(octet_value:u64,octet_index:u64)
  eight:u64 = const() {"value":8}
  shift:u64 = int.mul.wrap(octet_index,eight)
  shifted:u64 = int.shr.checked(octet_value,shift)
  byte:u8 = int.cast(shifted) {"mode":"wrap"}
  port:u16 = const() {"value":230}
  _ = x86.io.out8(port,byte)
  step:u64 = const() {"value":1}
  next:u64 = int.add.wrap(octet_index,step)
  again:bool = compare.lt(next,eight)
  branch again octet(octet_value,next) done()
block done()
  zero:u64 = const() {"value":0}
  ret(zero)
end
fn probe_emit(start_attempt:u64,start_count:u64) -> (u64) effects(privilege,trap) entry(start)
block start(start_attempt:u64,start_count:u64)
  status:u64 = call() {"function":"clock_status"}
  irr:u64 = call() {"function":"probe_irr"}
  flags:u64 = x86.rflags.read()
  a:u64 = call(start_attempt) {"function":"probe_emit_word"}
  b:u64 = call(start_count) {"function":"probe_emit_word"}
  c:u64 = call(status) {"function":"probe_emit_word"}
  d:u64 = call(irr) {"function":"probe_emit_word"}
  e:u64 = call(flags) {"function":"probe_emit_word"}
  ret(e)
end
'''
WAIT=r'''fn probe_wait() -> (u64) effects(privilege,trap) entry(start)
block start()
  first:u64 = const() {"value":0}
  jump wait(first)
block wait(wait_index:u64)
  status:u64 = call() {"function":"clock_status"}
  count:u64 = call() {"function":"probe_count"}
  irr:u64 = call() {"function":"probe_irr"}
  one:u64 = const() {"value":1}
  irq0:u64 = bit.and(irr,one)
  zero:u64 = const() {"value":0}
@condition@
  branch ready done() next(wait_index)
block next(next_index:u64)
  step:u64 = const() {"value":1}
  index:u64 = int.add.wrap(next_index,step)
  limit:u64 = const() {"value":1000000}
  allowed:bool = compare.lt(index,limit)
  branch allowed wait(index) bad()
block done()
  okay:u64 = const() {"value":1}
  ret(okay)
block bad()
  failed:u64 = const() {"value":0}
  ret(failed)
end
'''
ACTIVE=r'''  wanted:u64 = const() {"value":48}
  active:bool = compare.eq(status,wanted)
  clear:bool = compare.eq(irq0,zero)
  maximum:u64 = const() {"value":58000}
  late:bool = compare.lt(count,maximum)
  minimum:u64 = const() {"value":50000}
  live:bool = compare.gt(count,minimum)
  pair:bool = bool.and(active,clear)
  count_pair:bool = bool.and(late,live)
  ready:bool = bool.and(pair,count_pair)'''
PENDING=r'''  wanted:u64 = const() {"value":176}
  ended:bool = compare.eq(status,wanted)
  pending:bool = compare.eq(irq0,one)
  ready:bool = bool.and(ended,pending)'''
EXIT=r'''    call native_pit_prepare
    /* Capture the actual return, flags and complete reserved state, then exit.
     * Success/refusal classification is performed on the host from raw bytes. */
    pushfq
    pushq %rax
    movq %rsp,%rsi
    movl $16,%ecx
    movw $0xe5,%dx
1:  lodsb
    outb %al,%dx
    loop 1b
    addq $16,%rsp
    movl $(CLOCK_STATE-16),%esi
    movl $(CLOCK_BYTES+32),%ecx
2:  lodsb
    outb %al,%dx
    loop 2b
    movl $0x10,%eax
    outb %al,$0xf4
3:  hlt
    jmp 3b
'''


def changed(source:bytes,mode:str)->bytes:
    assert mode in MODES
    text=source.decode()
    edits=[('fn clock_arm() -> (u64) effects(privilege,trap) entry(start)\nblock start()',
            'fn clock_arm(arm_attempt:u64) -> (u64) effects(privilege,trap) entry(start)\nblock start(arm_attempt:u64)'),
           ('loaded:u64 = call() {"function":"clock_arm"}',
            'loaded:u64 = call(attempt_count) {"function":"clock_arm"}'),
           ('branch v8 count() bad()\nblock count()',
            'branch v8 delay(arm_attempt) bad()\n'+r'''block delay(delay_attempt:u64)
  delay_limit:u64 = const() {"value":@limit@}
  delay_wanted:bool = compare.lt(delay_attempt,delay_limit)
  branch delay_wanted paused(delay_attempt) count(delay_attempt)
block paused(paused_attempt:u64)
  pause_result:u64 = call() {"function":"probe_wait"}
  pause_one:u64 = const() {"value":1}
  pause_okay:bool = compare.eq(pause_result,pause_one)
  branch pause_okay count(paused_attempt) bad()
block count(count_attempt:u64)'''.replace('@limit@','1' if mode==MODES[0] else '8')),
           ('  v17:u64 = bit.or(v12,v16)\n  v18:u64',
            '  v17:u64 = bit.or(v12,v16)\n  observed:u64 = call(count_attempt,v17) {"function":"probe_emit"}\n  v18:u64')]
    for old,new in edits:
        assert text.count(old)==1,(mode,old)
        text=text.replace(old,new)
    return (text+HELPERS+WAIT.replace('@condition@',PENDING if mode==MODES[2] else ACTIVE)).encode()


def build(out,subjects):
    # Only the post-prepare continuation is replaced by a read-only observer.
    out.mkdir(parents=True,exist_ok=False)
    fixture=device.BOOT.read_text();old='    call native_pit_prepare\n'
    assert fixture.count(old)==1
    fixture=fixture.replace(old,EXIT)
    path=out/'observer.S';path.write_text(fixture)
    # Include files keep their normal repository identity, while generated
    # observer text is retained next to each image in the raw evidence.
    original=device.BOOT
    try:
        device.BOOT=path
        # The ordinary build's quoted includes must resolve beside its source.
        for include in ('net_pit_clock_observer.inc.S','tcp6_retransmit_observer.inc.S'):
            (out/include).write_bytes((ROOT/'tests/fixtures'/include).read_bytes())
        return device.build(out/'image',subjects,'syn')
    finally:device.BOOT=original


def observe(qemu,image,out,board,mode,binding):
    command=[qemu,'-machine',board,'-cpu','qemu64','-smp','1','-m','64M','-accel','tcg','-nodefaults','-display','none','-serial','none','-monitor','none','-no-reboot',
        '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9',
        '-netdev','user,id=n0','-device','e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=',
        '-kernel',str(image),'-d','int','-D',str(out/(board+'.trace.log'))]
    for name,port in (('prepare',0xe5),('attempts',0xe6)):
        command+=['-chardev',f'file,id={name},path={out/(board+"."+name+".bin")}','-device',f'isa-debugcon,iobase={port},chardev={name}']
    process=subprocess.run(command,capture_output=True,timeout=20)
    (out/(board+'.stdout.log')).write_bytes(process.stdout);(out/(board+'.stderr.log')).write_bytes(process.stderr)
    process_receipt=dict(command=command,exit=process.returncode,stdout=process.stdout.hex(),stderr=process.stderr.decode(errors='replace'))
    (out/(board+'.process.json')).write_text(json.dumps(process_receipt,sort_keys=True,indent=2)+'\n')
    assert process.returncode==33 and process.stderr==b'',process_receipt
    raw=(out/(board+'.prepare.bin')).read_bytes();attempts=(out/(board+'.attempts.bin')).read_bytes()
    assert len(raw)==16+device.clock.CLOCK_BYTES+32 and len(attempts)%40==0
    result,flags=struct.unpack_from('<2Q',raw);assert flags&512==0
    words=struct.unpack_from('<'+str((len(raw)-16)//8)+'Q',raw,16);assert words[:2]==words[-2:]==(device.clock.irq.SENTINEL,)*2
    state=words[2:-2];header=state[:16];assert state[16:]==(device.clock.irq.SENTINEL,)*(512*28)
    rows=[struct.unpack_from('<5Q',attempts,i) for i in range(0,len(attempts),40)]
    assert 1<=len(rows)<=8 and [r[0] for r in rows]==list(range(len(rows)))
    assert all(r[4]&512==0 for r in rows)
    if mode==MODES[0]:
        assert result==1 and 2<=len(rows)<=8
        assert all(0<r[1]<58976 and r[2]==0x30 and r[3]&1==0 for r in rows[:-1])
        assert 58976<=rows[-1][1]<=60000 and rows[-1][2]==0x30 and rows[-1][3]&1==0
        assert header==(0x50495443,1,0,60000,512,0,0,rows[-1][1],0,0,0,0,0,0,0,0)
    elif mode==MODES[1]:
        assert result==0 and len(rows)==8 and header==(0,)*16
        assert all(0<r[1]<58976 and r[2]==0x30 and r[3]&1==0 for r in rows)
    else:
        assert result==0 and len(rows)==1 and header==(0,)*16
        assert rows[0][1]>60000 and rows[0][2]==0xb0 and rows[0][3]&1==1
    assert not device.clock.irq.hardware_events((out/(board+'.trace.log')).read_text())
    receipt=dict(status='PASS',mode=mode,board=board,process=process_receipt,attempts=rows,prepare_result=result,clock_header=header,
                 published_epochs=header[2],real_pit_count_wait=True,unchanged_count_admission=True,unchanged_retry_cfg=True,
                 binding=binding,raw_sha256={name:sha((out/(board+'.'+name+'.bin')).read_bytes()) for name in ('prepare','attempts')})
    (out/(board+'.observed.json')).write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    return receipt


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--compiler-dir',type=Path,required=True)
    ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    ap.add_argument('--board',choices=['pc','q35']);ap.add_argument('--mode',choices=MODES);a=ap.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);core=a.compiler.resolve();kernel=a.compiler_dir.resolve();assert sha(core.read_bytes())==CORE_SHA
    inputs=device.frozen();device.save_inputs(out,inputs)
    identities=device.execution_identities(core,kernel,a.qemu,a.qemu_binary)
    report=dict(schema='heptakernel.native-tcp6-clock-retry-device.v1',status='FAIL',full_linux_acceptance='HOLD',
                compiler=device.validate_compiler(kernel),qemu_binary_sha256=sha(a.qemu_binary.read_bytes()),inputs=inputs,
                execution_binary_identities=identities,cases=[])
    try:
        subjects={name:compile_subject(core if name in ('protocol','timer') else kernel/'compiler-rebuilt-2',path.read_bytes(),out/('object-'+name),names) for name,(path,names) in device.SUBJECTS.items() if name!='irq'}
        for mode in ([a.mode] if a.mode else MODES):
            current=subjects.copy();current['irq']=compile_subject(kernel/'compiler-rebuilt-2',changed(device.CLOCK.read_bytes(),mode),out/('object-'+mode),device.SUBJECTS['irq'][1])
            image,binding=build(out/mode,current)
            for board in ([a.board] if a.board else ['pc','q35']):
                report['cases'].append(observe(a.qemu,image,out/mode,board,mode,binding))
        assert device.frozen()==inputs
        assert device.execution_identities(core,kernel,a.qemu,a.qemu_binary)==identities
        report.update(status='PASS',source_hashes_unchanged=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'cases':[(c['mode'],c['board'],len(c['attempts']),c['prepare_result']) for c in report['cases']]}))
if __name__=='__main__':main()
