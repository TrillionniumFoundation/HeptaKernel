#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe unpaced real Linux TCP against the unchanged single-flight INTx target.

This is a separate boundary probe. Any natural IRQ/coalescing failure is retained
as FAIL, never repaired by host packet pacing or target mutation.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import struct
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import test_net_tcp6_linux_peer as peer
import test_net_tcp6_irq as composed
import test_net_e1000_irq as irq
from net_ipv6_support import ROOT,CORE_SHA,LINKER,sha,run,section,symbol,compile_subject,bind_text


def build(directory,core,kernel):
    directory.mkdir()
    subjects={name:compile_subject(core if name=='protocol' else kernel/'compiler-rebuilt-2',source.read_bytes(),
              directory/('native-'+name),names) for name,(source,names) in composed.SUBJECTS.items()}
    source=irq.BOOT.read_bytes()
    source=peer.replace_once(source,b'    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n',
        b'    cmpb $4,tcp_state+4(%rip)\n    jne frame_loop\n')
    # Only the independent observer tolerates hardware writes to other RX slots.
    # Existing IRQ phase/cause guards, EOI, native worker and raw entry stay exact.
    source=peer.replace_once(source,b'    jmp frame_loop\n\n.macro SAVE_GPRS',
        b'    movl $1,burst_active(%rip)\n    jmp frame_loop\n\n.macro SAVE_GPRS')
    derived=directory/'observer-input.S';derived.write_bytes(source)
    objects=[]
    for name,path in (('observer',derived),('owner-views',peer.device.ADAPTER),('pci',peer.ndp.PCI_OBSERVER),
                     ('mcast',peer.ndp.MCAST_OBSERVER),('burst-check',peer.BURST)):
        obj=directory/(name+'.o')
        flags=['-DNET_FRAME_COUNT=255','-DNET_BURST_RX','-DNET_PROTOCOL_ENTRY=net_tcp6_entry',
               '-DNET_TCP6_ISS='+str(peer.device.ISS)]
        run(['cc','-m64','-c','-nostdlib','-fno-pie',*flags,path,'-o',obj]);objects.append(obj)
    assert not re.search(r'\b(?:iretq?|iretl|sysretq?|lidt)\s',run(['objdump','-d',objects[0]]).decode())
    elf,image=directory/'guest.elf',directory/'guest32.elf'
    run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',elf,
         *objects,*(s['path'] for s in subjects.values())])
    assert not run(['nm','-u',elf]).strip()
    run(['objcopy','-O','elf32-i386',elf,image])
    assert section(elf,directory/'elf.text')==section(image,directory/'image.text')
    return image,dict(image_sha256=sha(image.read_bytes()),elf_sha256=sha(elf.read_bytes()),
        native_text=bind_text(elf,list(subjects.values()),directory),
        symbols={name:symbol(elf,name) for name in ('native_kernel_rf_irq','native_e1000_irq_dispatch','stack_top',
            'rx_wait_resume','tx_wait_resume','completion_fault','worker_fault','tcp_state')},
        observer_sha256={p.name:sha(p.read_bytes()) for p in objects},observer_source_sha256=sha(source))


def inspect(directory,row,binding):
    incoming,partial_in=peer.frames(directory/'linux-to-peer.stream')
    outgoing,partial_out=peer.frames(directory/'hepta-to-peer.stream')
    row['wire']=[dict(direction=name,index=i,hex=f.hex()) for name,frames in
        (('linux-to-hepta',incoming),('hepta-to-linux',outgoing)) for i,f in enumerate(frames)]
    row['partial_wire_bytes']=[partial_in,partial_out]
    raw=(directory/'owner.bin').read_bytes()
    row['owner_records']=[dict(result=struct.unpack_from('<I',raw,i)[0],state_hex=raw[i+20:i+660].hex())
                         for i in range(0,len(raw)-675,676)]
    row['linux_observations']=[json.loads(line.split(peer.MARKER,1)[1])
        for line in (directory/'linux.stdout').read_bytes().splitlines() if peer.MARKER in line]
    data,diagnostic,extra,snapshot,cpu_raw,state,dma=irq.parse_diagnostic(directory/'diag.bin')
    row.update(diagnostic=diagnostic,extra=extra,irq_header=state[:32],diagnostic_sha256=sha(data),
        irq_records=[list(state[32+i*16:48+i*16]) for i in range(state[8])],
        dma_sha256=sha(dma),last_wait_gprs=snapshot,raw_cpu_frame=cpu_raw)
    trace=(directory/'hepta.trace.log').read_text();events=irq.hardware_events(trace)
    row['hardware_events']=events;row['trace_sha256']=sha(trace.encode())
    phase,icr,ims=state[6],state[12],state[13]
    row['last_irq_observation']=dict(phase=phase,icr=icr,icr_hex=hex(icr),ims=ims,
        masked_cause=icr&0x81,rx=state[9],tx=state[10],completed=state[11],published_irqs=state[8])
    row['pci']=irq.observe_pci(directory/'pci.bin',0)
    row['multicast']=irq.observe_mcast(directory/'mcast.bin')
    if row['exits'].get('hepta')!=33:
        if phase==2 and icr&0x81==0x81:
            row['blocker']='native INTx phase 2 requires TXDW-only cause 1; actual ICR includes RX+TX 0x81'
        elif phase==0 and icr&0x81==0x81:
            row['blocker']='native INTx phase 0 requires RX-only cause 0x80; actual ICR includes RX+TX 0x81'
        elif phase==2 and icr&0x81==1 and state[19]&0x80000 and diagnostic[26]&0x80:
            row['blocker']='native INTx deassert guard observed PCI interrupt asserted after TX ICR read; a new RX cause remained pending'
            row['native_zero_return_trap']=events[-1]['registers']['rax']==0 and diagnostic[20]==6
        else: row['blocker']='native or independent observer rejected the actual unpaced trace; inspect original diagnostics'
        raise AssertionError(row['blocker'])
    assert not row['timed_out'] and row['exits']=={'hepta':33,'linux':33}
    assert not partial_in and not partial_out
    assert events[-1]['rip']==binding['symbols']['completion_fault']
    assert row['owner_records'][-1]['state_hex'][8:10]=='04'
    assert state[11]==len(row['owner_records'])-1 and state[6]==0
    assert row['pci']['mismatches']==0 and row['multicast']['all_match']
    assert row['linux_observations'][-1]['status']=='PASS'
    selected=[f for f in incoming if f[:6] in (peer.tcp.MAC,bytes.fromhex('3333ff000002'),b'\xff'*6)]
    owner=peer.tcp.model(b'',2048,peer.tcp.fresh(peer.device.ISS))[2]
    expected=[(0,owner)];replies=[]
    for f in selected:
        status,wire,owner=peer.endpoint.model(f,2048,owner);expected.append((status,owner))
        if wire:replies.append(wire)
    assert len(raw)==676*len(expected) and len(row['owner_records'])==len(expected)
    for i,((status,owner),observed) in enumerate(zip(expected,row['owner_records'])):
        assert observed==dict(result=status,state_hex=owner.hex())
        assert raw[i*676+4:i*676+20]==b'\x96'*16 and raw[i*676+660:i*676+676]==b'\x69'*16
    assert outgoing==replies
    assert state[9]==state[11]==len(selected) and state[10]==len(replies)
    assert all(dma[i*16+8:i*16+16]==bytes(8) for i in range(len(selected)))
    assert diagnostic[30]==diagnostic[31]==len(replies)%16
    irq.compare_frame(diagnostic[:20],events[-1],'real-linux-peer/final')
    row['protocol_oracle_exact']=True
    row.update(status='PASS',bounded_real_peer_only=True,generic_irq_concurrency_qualified=False)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--kernel-build',type=Path,required=True);ap.add_argument('--qemu',type=Path,required=True)
    ap.add_argument('--qemu-binary',type=Path,required=True);ap.add_argument('--core-compiler',type=Path,required=True)
    ap.add_argument('--kernel-rf-compiler-dir',type=Path,required=True);ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.linux-tcp-peer-intx-boundary.v1',status='FAIL',full_linux_acceptance='HOLD',
        host_packet_synthesis=False,host_packet_throttling=False,hepta_socket_syscall_abi=False,
        generic_irq_concurrency_qualified=False,unchanged_hia_targets=True,runs=[])
    def save():(out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    paths=[peer.INIT,Path(__file__).resolve(),Path(peer.__file__).resolve(),irq.BOOT,peer.BURST,peer.device.ADAPTER,
        peer.ndp.PCI_OBSERVER,peer.ndp.MCAST_OBSERVER,LINKER,*[p for p,n in composed.SUBJECTS.values()]]
    frozen={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths};report['source_inputs']=frozen
    try:
        assert sha(args.qemu_binary.read_bytes())==peer.linux.QEMU_SHA256
        assert sha(args.core_compiler.read_bytes())==CORE_SHA
        report['compiler']=irq.validate_compiler(args.kernel_rf_compiler_dir)
        report['kernel_sha256']=sha((args.kernel_build/'arch/x86/boot/bzImage').read_bytes())
        initrd,report['linux_init']=peer.build_init(out)
        image,binding=build(out/'hepta-image',args.core_compiler,args.kernel_rf_compiler_dir);report['hepta_image']=binding
        for board in ('pc','q35'):
            row=dict(status='FAIL',board=board);report['runs'].append(row);save()
            try:
                directory=out/board
                row.update(peer.capture_pair(args.qemu,image,args.kernel_build/'arch/x86/boot/bzImage',initrd,
                                             board,directory,15,irq_trace=True))
                inspect(directory,row,binding)
            except Exception as exc:row['error']=repr(exc)
            save();print(board,row['status'],row.get('exits'),row.get('last_irq_observation'),row.get('error'),flush=True)
        assert {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in paths}==frozen
        report['inputs_reread_unchanged']=True
        if all(r['status']=='PASS' for r in report['runs']):report['status']='PASS'
    except Exception as exc:report['error']=repr(exc)
    finally:save()
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__':raise SystemExit(main())
