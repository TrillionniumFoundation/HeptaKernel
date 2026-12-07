#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real PIT timeout -> native retransmit -> e1000 DMA -> independent peer ACK."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import random
import re
import secrets
import selectors
import shutil
import socket
import struct
import subprocess
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parent))
import net_tcp6_support as tcp
import net_tcp6_retransmit_support as ref
import test_net_tcp6_retransmit as host
import test_net_pit_clock as clock
import test_net_tcp6_irq as net
from net_ipv6_support import ROOT, CORE_SHA, BAD, LINKER, sha, run, section, symbol, compile_subject, bind_text
sys.path.insert(0,str(ROOT))
from tools.bootstrap_hia_kernel_rf import validate_compiler
BOOT=ROOT/'tests/fixtures/net_tcp6_retransmit.S'
CLOCK=ROOT/'src/net_tcp6_retransmit_clock.hepta'
OBSERVER=ROOT/'tests/fixtures/tcp6_retransmit_observer.inc.S'
CHANGES=ROOT/'tests/net_tcp6_retransmit_fixture_changes.json'
ISS=0xfffffff0
SUBJECTS={**clock.SUBJECTS,'irq':(CLOCK,{**clock.SYMBOLS,'f15':'native_tcp6_polling_nic'}),
          'protocol':(ROOT/'src/net_ethernet_tcp6.hepta',{'f0':'net_tcp6_owner'}),
          'timer':(host.SOURCE,{'f0':'native_tcp6_retransmit'})}
CONTROLS=('credit-partly-elapsed-first-window','retransmit-acknowledged-prefix','omit-fin-on-retransmit')


def inheritance():
    source=CLOCK.read_text();old=clock.SOURCE.read_text();lines=old.splitlines();lines[1]=lines[1][:-1]+',f15)'
    expected=('\n'.join(lines)+'\n').replace('{"function":"clock_arm"}','{"function":"clock_retry_arm"}')
    assert source.startswith(expected)
    base=clock.BOOT.read_text()
    for before,after in json.loads(CHANGES.read_text()):
        assert base.count(before)==1
        base=base.replace(before,after)
    assert BOOT.read_text()==base+'\n#include "tcp6_retransmit_observer.inc.S"\n'
    assert 'rt_timer+' not in BOOT.read_text().split('rt_send:',1)[0].split('frame_loop:',1)[1]
    return dict(original_clock_body_sha256=sha(old.encode()),native_nic_disable_added=True,clock_arm_call_sites=2,bounded_active_window_retry_added=True,
                fixture_transformations=len(json.loads(CHANGES.read_text())))


def build(out,subjects,scenario):
    out.mkdir(parents=True,exist_ok=False);objects=[]
    for name,path in (('boot',BOOT),('owner',ROOT/'arch/x86_64/net_tcp6_views.S'),
                      ('pci',ROOT/'tests/fixtures/net_native_pci_observer.S'),
                      ('mcast',ROOT/'tests/fixtures/net_ndp_multicast_observer.S')):
        obj=out/(name+'.o');flags=['-DNET_FRAME_COUNT='+('4' if scenario=='syn' else '5'),'-DNET_TCP6_ISS='+str(ISS)]
        run(['cc','-m64','-c','-nostdlib','-fno-pie',*flags,path,'-o',obj]);objects.append(obj)
    elf=out/'guest.elf';image=out/'guest32.elf'
    run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',elf,*objects,*(s['path'] for s in subjects.values())])
    assert not run(['nm','-u',elf]).strip()
    run(['objcopy','-O','elf32-i386',elf,image]);assert section(elf,out/'elf.text')==section(image,out/'image.text')
    symbols={name:symbol(elf,name) for name in ('tcp_state','rt_timer','rt_wait_resume','stack_top','completion_fault','native_kernel_rf_irq')}
    assert 0x100000 <= symbols['tcp_state'] < 0x300000-672 and symbols['stack_top']<0x400000
    return image,dict(elf_sha256=sha(elf.read_bytes()),image_sha256=sha(image.read_bytes()),symbols=symbols,
                      native_text=bind_text(elf,list(subjects.values()),out),assembly_objects={p.name:sha(p.read_bytes()) for p in objects})


def run_peer(qemu,image,board,scenario,out):
    peer,device=socket.socketpair();peer.setblocking(False)
    stdout=bytearray();incoming=bytearray();pending=bytearray();rx=[];wire=[];raw_wire=bytearray()
    state=tcp.model(b'',2048,tcp.fresh(ISS))[2];initial=state;ready=False;phase='initial';completed=0;serial_at=10;started=time.monotonic();timed_out=False
    seed=secrets.token_bytes(32);rng=random.Random(int.from_bytes(seed,'big'));irs=0xfffffff8
    payload=rng.randbytes(61);peer_args=dict(peer_mac=bytes([2])+rng.randbytes(5),peer_ip=bytes([253])+rng.randbytes(15),port=rng.randrange(1024,65536))
    normal=b'';want_data=False;expected_tx=0
    command=[qemu,'-machine',board,'-cpu','qemu64','-smp','1','-m','64M','-accel','tcg','-nodefaults','-display','none','-serial','none','-monitor','none','-no-reboot',
             '-device','isa-debug-exit,iobase=0xf4,iosize=0x04','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9',
             '-netdev',f'socket,id=n0,fd={device.fileno()}','-device','e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=',
             '-kernel',str(image),'-d','int','-D',str(out/(board+'.trace.log'))]
    for name,port in (('owner',0xe8),('samples',0xe7),('clock',0xed),('waits',0xee),('timer',0xef),('diag',0xec),('pci',0xea),('mcast',0xeb)):
        command+=['-chardev',f'file,id={name},path={out/(board+"."+name+".bin")}','-device',f'isa-debugcon,iobase={port},chardev={name}']
    err=out/(board+'.stderr.log')
    with err.open('wb') as error:
        proc=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=error,pass_fds=(device.fileno(),));device.close();selector=selectors.DefaultSelector()
        selector.register(proc.stdout,selectors.EVENT_READ,'stdout');selector.register(peer,selectors.EVENT_READ,'wire')
        def send(data=b'',flags=16,seq=None,ack=None):
            nonlocal state,normal
            frame=tcp.packet(seq=tcp.get(state,20) if seq is None else seq,ack=tcp.get(state,16) if ack is None else ack,
                             data=data,flags=flags,flow=0x60000000|len(rx),**peer_args)
            result,reply,after=tcp.model(frame,2048,state);assert result!=BAD
            rx.append(dict(frame_hex=frame.hex(),before=state.hex(),result=result,reply_hex=reply.hex(),after=after.hex(),seconds=time.monotonic()-started))
            state=after;normal=reply;pending.extend(struct.pack('!I',len(frame))+frame);selector.modify(peer,selectors.EVENT_READ|selectors.EVENT_WRITE,'wire')
        try:
            while selector.get_map():
                remaining=25-(time.monotonic()-started)
                if remaining<=0:timed_out=True;break
                for key,events in selector.select(min(remaining,.2)):
                    if key.data=='stdout':
                        chunk=os.read(proc.stdout.fileno(),4096)
                        if not chunk:selector.unregister(proc.stdout);continue
                        stdout.extend(chunk)
                        if not ready and len(stdout)>=10 and stdout[:1]==b'I' and stdout[9:10]==b'R':
                            ready=True;send(flags=2,seq=irs,ack=0);phase='syn_original'
                        if ready:
                            completed+=stdout[serial_at:].count(ord('d'));serial_at=len(stdout)
                            if want_data and completed>=2:
                                send(data=payload,flags=25);want_data=False;phase='data_original'
                        continue
                    if events&selectors.EVENT_WRITE and pending:
                        try:n=peer.send(pending)
                        except (BrokenPipeError,ConnectionResetError):selector.unregister(peer);continue
                        del pending[:n]
                        if not pending:selector.modify(peer,selectors.EVENT_READ,'wire')
                    if events&selectors.EVENT_READ:
                        try:chunk=peer.recv(65536)
                        except ConnectionResetError:chunk=b''
                        if not chunk:
                            if peer in selector.get_map():selector.unregister(peer)
                            continue
                        raw_wire.extend(chunk);incoming.extend(chunk)
                        while len(incoming)>=4:
                            size=struct.unpack_from('!I',incoming)[0];assert 14<=size<=65536
                            if len(incoming)<4+size:break
                            frame=bytes(incoming[4:4+size]);del incoming[:4+size]
                            expected=normal if phase.endswith('original') else ref.retransmission(state) if phase.endswith('retry') else b''
                            wire.append(dict(phase=phase,frame_hex=frame.hex(),expected_hex=expected.hex(),matches=frame==expected,seconds=time.monotonic()-started))
                            if phase=='syn_original':
                                if scenario=='syn':phase='syn_retry'
                                else:send();want_data=True;phase='handshake_ack'
                            elif phase=='syn_retry':send();want_data=True;phase='handshake_ack'
                            elif phase=='data_original':
                                if scenario=='syn':send();phase='done'
                                else:phase='data_retry'
                            elif phase=='data_retry':
                                send(ack=(tcp.get(state,72)+len(payload)//2)&tcp.MASK);phase='tail_retry'
                            elif phase=='tail_retry':send();phase='done'
                            else:raise AssertionError(('unexpected frame',phase))
                            if want_data and completed>=2:
                                send(data=payload,flags=25);want_data=False;phase='data_original'
            if timed_out:proc.kill()
            code=proc.wait(timeout=3)
        finally:
            if proc.poll() is None:proc.kill();proc.wait(timeout=3)
            selector.close();peer.close();proc.stdout.close()
    (out/(board+'.stdout.log')).write_bytes(stdout);(out/(board+'.wire.bin')).write_bytes(raw_wire)
    result=dict(board=board,scenario=scenario,command=command,exit=code,ready=ready,timed_out=timed_out,serial=stdout.decode(errors='replace'),stderr=err.read_text(errors='replace'),
                seconds=time.monotonic()-started,inputs=rx,wire=wire,initial_owner=initial.hex(),final_owner=state.hex(),phase=phase,completed_rx=completed,truncated_wire=len(incoming),seed=seed.hex())
    (out/(board+'.peer.json')).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


def inspect(out,board,peer,binding,save=True):
    assert not peer['timed_out'] and peer['exit']==33,(board,peer['serial'],peer['stderr'])
    assert peer['ready'] and peer['phase']=='done' and not peer['truncated_wire']
    assert len(peer['inputs'])==peer['completed_rx']==(4 if peer['scenario']=='syn' else 5)
    assert len(peer['wire'])==(3 if peer['scenario']=='syn' else 4)
    expected_states=[bytes.fromhex(peer['initial_owner'])]+[bytes.fromhex(x['after']) for x in peer['inputs']]
    raw=(out/(board+'.owner.bin')).read_bytes();assert len(raw)==676*len(expected_states)
    for i,wanted in enumerate(expected_states):
        row=raw[i*676:(i+1)*676];assert row[4:20]==bytes([0x96])*16 and row[660:]==bytes([0x69])*16 and row[20:660]==wanted
        assert struct.unpack_from('<I',row)[0]==(0 if i==0 else peer['inputs'][i-1]['result'])
    data=(out/(board+'.timer.bin')).read_bytes();records=[];errors=[];at=0;last_after=bytes(ref.TIMER_BYTES);completed=0;prepared=[]
    while at<len(data):
        assert len(data)-at>=1024
        header=struct.unpack_from('<8Q',data,at);owner=data[at+64:at+704];before=data[at+704:at+864];after=data[at+864:at+1024];at+=1024
        index,result,slot,tdh,tdt,cmd,status,tx_count=header
        assert index==len(records)+1 and owner in expected_states and before[32:]==last_after[32:]
        wanted,wire,changed=ref.model(owner,before,2048)
        actual=b''
        if result not in (0,BAD):assert result<=586;actual=data[at:at+result];assert len(actual)==result;at+=result;prepared.append(actual)
        mismatch=[]
        if result!=wanted:mismatch.append('result')
        if after!=changed:mismatch.append('timer')
        if actual!=wire:mismatch.append('wire')
        op,epoch,generation,una,nxt=struct.unpack_from('<QQQII',before)
        if op==ref.TX_DONE:
            assert tx_count==completed+1 and tdh==tdt==(slot+1)%16 and status==1
            assert cmd>>16==0x0b00 and 74<=cmd&0xffff<=586
            assert (generation,una,nxt)==ref.ticket(before)
            completed=tx_count
        else:assert tx_count==completed
        records.append(dict(index=index,header=header,operation=op,epoch=epoch,completion_ticket=[generation,una,nxt],
                            before_hex=before.hex(),after_hex=after.hex(),owner_hex=owner.hex(),result=result,wire_hex=actual.hex(),mismatches=mismatch))
        if mismatch:errors.append(index)
        last_after=after
    assert at==len(data) and completed==len(peer['wire'])
    # Every admitted timestamp came from an actual native PIT reader call.
    samples=(out/(board+'.samples.bin')).read_bytes();assert len(samples)%320==0
    accepted=[];sample_records=[]
    for i in range(len(samples)//320):
        row=struct.unpack_from('<40Q',samples,i*320);tag,result=row[:2];before=row[2:18];after=row[18:34];out_before,out_after,irr_before,irr_after,flags,magic=row[34:]
        assert flags&512==0 and magic==0x50495453 and before[2]==after[2]
        expected=list(before)
        if before[1]==3:admitted={ref.MAX_EPOCH+15}
        else:
            assert before[1]==2 and out_before&127==out_after&127==0x30
            admitted={ref.MAX_EPOCH} if out_before&128 or irr_before&1 else {before[2]} if not(out_after&128 or irr_after&1) else {ref.MAX_EPOCH,before[2]}
        assert result in admitted
        if result==ref.MAX_EPOCH:expected[12]+=1
        elif result!=ref.MAX_EPOCH+15:expected[5]+=1;expected[6]=before[2]
        assert tuple(expected)==after
        if tag in (17,18,19) and result<ref.MAX_EPOCH:accepted.append((tag-16,result))
        sample_records.append(dict(tag=tag,epoch=result,admitted=sorted(admitted)))
    assert accepted==[(r['operation'],r['epoch']) for r in records]
    # Compare actual clock IRQ frames against independent CPU events and waits.
    events=clock.irq.hardware_events((out/(board+'.trace.log')).read_text());assert events
    terminal=events[-1]
    assert terminal['vector']==6 and terminal['rip']==binding['symbols']['completion_fault']
    assert terminal['error']==0 and not terminal['software'] and terminal['cpl']==0
    raw_diag,diagnostic,extra,snapshot,captured,irq_state,dma=clock.irq.parse_diagnostic(out/(board+'.diag.bin'))
    assert diagnostic[20]==terminal['vector']
    clock.irq.compare_frame(diagnostic[:20],terminal,'timer/exact-normal-completion')
    assert all(e['vector']==32 and not e['software'] and e['cpl']==0 for e in events[:-1])
    clock_raw=(out/(board+'.clock.bin')).read_bytes();assert len(clock_raw)==5+64+clock.CLOCK_BYTES+32 and clock_raw[:5]==b'PCLK1'
    words=struct.unpack_from('<'+str((clock.CLOCK_BYTES+32)//8)+'Q',clock_raw,69);assert words[:2]==words[-2:]==(clock.irq.SENTINEL,)*2
    header=words[2:18];count=header[2];assert count==len(events)-1 and count>=22 and header[1]==3
    records_clock=[];state=words[2:-2]
    for i,event in enumerate(events[:-1]):
        row=state[16+28*i:44+28*i];assert row[:5]==(i+1,i,1,0,0xb0) and 58976<=row[5]<=60000
        clock.irq.compare_frame(row[8:],event,'native timer/full IRQ')
        assert event['rip']==binding['symbols']['rt_wait_resume']
        records_clock.append(row)
    assert state[16+28*count:]==(clock.irq.SENTINEL,)*(512*28-28*count)
    waits=(out/(board+'.waits.bin')).read_bytes();assert len(waits)%144==0
    waiting=[struct.unpack_from('<18Q',waits,144*i) for i in range(len(waits)//144)]
    assert len(waiting)==count
    for i,(wait,event) in enumerate(zip(waiting,events[:-1])):
        assert wait[0]==i+1 and wait[1]&512==0
        for j,name in enumerate(clock.irq.REGISTERS):assert wait[j+2]==event['registers'][name],(i,name)
    mismatches=[i for i,row in enumerate(peer['wire']) if not row['matches']]
    result=dict(status='PASS' if not(errors or mismatches) else 'DETECTED',clock_irqs=count,completed_transmissions=completed,
                timer_calls=len(records),prepared_retransmissions=len(prepared),timer_mismatches=errors,wire_mismatches=mismatches,
                timer_records=records,clock_samples=sample_records,clock_header=header,clock_records=records_clock,
                fully_compared_irq_frames=count,immutable_tcp_owner_records=len(expected_states),native_ticket_completion_binding=True,
                terminal_event=terminal,terminal_diagnostic=diagnostic,exact_terminal_frame_compared=True)
    if save:(out/(board+'.observed.json')).write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    return result


def frozen():
    paths=clock.dependencies()|{CLOCK,BOOT,OBSERVER,CHANGES,host.SOURCE,ROOT/'tests/test_net_tcp6_retransmit_qemu.py',ROOT/'tests/net_tcp6_retransmit_support.py',ROOT/'tests/test_net_tcp6_retransmit.py'}
    paths.update(ROOT/name for name in ('tools/net_tcp6_retransmit_device.mk','docs/net-tcp6-retransmit-device.md','tests/test_net_tcp6_retransmit_clock_retry.py'))
    paths.update(path for path,names in SUBJECTS.values())
    return net.tcp_host.frozen_inputs(paths)


def execution_identities(core,kernel,qemu,qemu_binary):
    paths={name:Path(shutil.which(name)).resolve() for name in ('cc','as','ld','objcopy','objdump','nm')}
    paths.update(python=Path(sys.executable).resolve(),core_compiler=core,
                 kernel_compiler=kernel/'compiler-rebuilt-2',qemu_launcher=Path(shutil.which(qemu) or qemu).resolve(),
                 qemu_binary=qemu_binary.resolve())
    return {name:dict(path=str(path),sha256=sha(path.read_bytes()),bytes=path.stat().st_size) for name,path in paths.items()}


def save_inputs(out,inputs):
    for relative,digest in inputs.items():
        data=(ROOT/relative).read_bytes();assert sha(data)==digest
        path=out/'inputs'/relative;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(data)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--compiler',type=Path,required=True);ap.add_argument('--compiler-dir',type=Path,required=True);ap.add_argument('--qemu',required=True);ap.add_argument('--qemu-binary',type=Path,required=True);ap.add_argument('--output',type=Path,required=True);ap.add_argument('--positive-only',action='store_true');ap.add_argument('--board',choices=['pc','q35']);a=ap.parse_args()
    out=a.output.resolve();out.mkdir(parents=True,exist_ok=False);core=a.compiler.resolve();kernel=a.compiler_dir.resolve();assert sha(core.read_bytes())==CORE_SHA
    inputs=frozen();save_inputs(out,inputs);identities=execution_identities(core,kernel,a.qemu,a.qemu_binary)
    report=dict(schema='heptakernel.native-tcp6-retransmit-device.v1',status='FAIL',full_linux_acceptance='HOLD',
        polling_nic=True,native_pit_irq=True,interrupt_driven_nic=False,guest_socket_abi=False,compiler=validate_compiler(kernel),
        qemu_binary_sha256=sha(a.qemu_binary.read_bytes()),inputs=inputs,execution_binary_identities=identities,
        inheritance=inheritance(),cases=[],positive_only=a.positive_only)
    try:
        subjects={name:compile_subject(core if name in ('protocol','timer') else kernel/'compiler-rebuilt-2',path.read_bytes(),out/('object-'+name),names) for name,(path,names) in SUBJECTS.items()}
        controls=host.mutations(host.SOURCE.read_bytes());plans=[('positive-syn','syn',None),('positive-data','data',None)]
        if not a.positive_only:plans += [(name,'data',name) for name in CONTROLS]
        for name,scenario,control in plans:
            current=subjects.copy()
            if control:current['timer']=compile_subject(core,controls[control],out/('object-'+name),SUBJECTS['timer'][1])
            image,binding=build(out/name,current,scenario)
            for board in ([a.board] if a.board else ['pc','q35']):
                peer=run_peer(a.qemu,image,board,scenario,out/name);observed=inspect(out/name,board,peer,binding)
                assert observed['status']==('DETECTED' if control else 'PASS'),(name,board,observed['status'])
                report['cases'].append(dict(name=name,board=board,scenario=scenario,kind='control' if control else 'positive',binding=binding,peer=peer,observed=observed))
        assert frozen()==inputs and sha(core.read_bytes())==CORE_SHA
        assert execution_identities(core,kernel,a.qemu,a.qemu_binary)==identities
        report.update(status='PASS',source_and_compiler_hashes_unchanged=True)
    finally:(out/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps({'status':report['status'],'cases':[(x['name'],x['board'],x['observed']['clock_irqs']) for x in report['cases']]}))
if __name__=='__main__':main()
