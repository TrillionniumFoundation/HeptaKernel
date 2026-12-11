#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Two owned QEMU guests: actual pinned Linux TCP socket and native HIA endpoint.

The host relays original framed Ethernet bytes immediately in both directions.
It does not produce packets, call a socket emulation or feed the oracle to either
VM. All oracle comparisons happen after original execution has been retained.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import selectors
import shutil
import socket
import stat
import struct
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_pinned_linux_open_order as linux
import test_net_tcp6_endpoint as endpoint
import test_net_tcp6_qemu as device
import test_net_ndp_qemu as ndp
import net_tcp6_support as tcp
from net_ipv6_support import (ROOT, CORE_SHA, BAD, BOOT, LINKER, QUEUE, QUEUE_NAMES,
    sha, run, section, symbol, compile_subject, bind_text, validate_compiler)
INIT = ROOT / 'tests/linux_reference/tcp_peer_init.c'
COMPLETION = ROOT / 'tests/fixtures/net_tcp6_linux_completion.S'
BURST = ROOT / 'tests/fixtures/net_burst_observer.S'
MARKER = b'HEPTAKERNEL_TCP_PEER '
SIZES = (1, 7, 64, 511, 512)


def replace_once(data, old, new):
    assert data.count(old) == 1, old
    return data.replace(old, new)


def build_subject(directory, core, kernel):
    directory.mkdir()
    subjects = [compile_subject(kernel / 'compiler-rebuilt-2', QUEUE.read_bytes(), directory / 'queue', QUEUE_NAMES),
        compile_subject(kernel / 'compiler-rebuilt-2', ndp.PCI.read_bytes(), directory / 'pci', {'f0':'native_e1000_pci'}),
        compile_subject(kernel / 'compiler-rebuilt-2', ndp.MCAST.read_bytes(), directory / 'mcast', {'f0':'native_ndp_multicast'}),
        compile_subject(core, endpoint.SOURCE.read_bytes(), directory / 'owner', {'f0':'net_tcp6_owner'})]
    # This test-only derived observer changes no HIA target or existing fixture.
    # Native completion/release and their original checks precede CLOSED exit.
    boot = BOOT.read_bytes()
    boot = replace_once(boot, b'frame_loop:\n', b'frame_loop:\n    movq $0,linux_peer_tx_result(%rip)\n')
    boot = replace_once(boot, b'completed:\n', b'completed:\n    movq %rax,linux_peer_tx_result(%rip)\n')
    boot = replace_once(boot, b'    NET_QUEUE_CALL net_rx_release\n    cmpq $1,%rax\n',
        b'    NET_QUEUE_CALL net_rx_release\n    movq %rax,linux_peer_release_result(%rip)\n    cmpq $1,%rax\n')
    boot = replace_once(boot, b'    incl %r12d\n    incl %r13d\n',
        b'    call linux_peer_completed\n    incl %r12d\n    incl %r13d\n')
    boot = replace_once(boot, b'    cmpl $NET_FRAME_COUNT,%r12d\n    jne frame_loop\n',
        b'    cmpb $4,tcp_state+4(%rip)\n    jne frame_loop\n')
    derived = directory / 'observer-input.S'; derived.write_bytes(boot)
    objects=[]
    for name, source in (('boot',derived),('owner-views',device.ADAPTER),('pci-observer',ndp.PCI_OBSERVER),
                         ('mcast-observer',ndp.MCAST_OBSERVER),('burst-observer',BURST),('completion',COMPLETION)):
        obj=directory/(name+'.o')
        flags=['-DHEPTAKERNEL_NATIVE_E1000_PCI','-DHEPTAKERNEL_NATIVE_NDP_MCAST','-DNET_BURST_RX',
               '-DNET_PROTOCOL_ENTRY=net_tcp6_entry','-DNET_MIN_REPLY=60','-DNET_TCP6_ISS='+str(device.ISS)]
        run(['cc','-m64','-c','-nostdlib','-fno-pie',*flags,source,'-o',obj]);objects.append(obj)
    elf,image=directory/'guest.elf',directory/'guest32.elf'
    run(['ld','-nostdlib','-z','noexecstack','-z','max-page-size=0x1000','-T',LINKER,'-o',elf,
         *objects,*(s['path'] for s in subjects)])
    assert not run(['nm','-u',elf]).strip()
    run(['objcopy','-O','elf32-i386',elf,image])
    assert section(elf,directory/'elf.text')==section(image,directory/'image.text')
    return image,dict(image_sha256=sha(image.read_bytes()),elf_sha256=sha(elf.read_bytes()),
        native_text=bind_text(elf,subjects,directory),owner_address=symbol(elf,'tcp_state'),
        observer_source_sha256=sha(boot),observer_objects={p.name:sha(p.read_bytes()) for p in objects},
        observer_only_changes=['reset/capture original native TX return','capture original native RX release return',
            'record after native descriptor completion and release checks','exit after native owner CLOSED'])


def build_init(output):
    cc=Path(shutil.which('gcc')).resolve();init=output/'init'
    command=[str(cc),'-std=c11','-Os','-ffreestanding','-fno-builtin','-fno-stack-protector',
        '-fno-tree-loop-distribute-patterns','-fno-strict-aliasing','-fno-pie','-no-pie','-nostdlib',
        '-static','-Wl,--build-id=none','-Wl,-e,_start',str(INIT),'-o',str(init)]
    p=subprocess.run(command,capture_output=True)
    (output/'compile.command.json').write_text(json.dumps(command,indent=2)+'\n')
    (output/'compile.stdout').write_bytes(p.stdout);(output/'compile.stderr').write_bytes(p.stderr)
    assert p.returncode==0,p.stderr
    assert not run(['nm','-u',init]).strip() and b'INTERP' not in run(['readelf','-l',init])
    guard=subprocess.run([str(init)],capture_output=True)
    assert guard.returncode==78 and not guard.stdout and not guard.stderr
    entries=[('dev',stat.S_IFDIR|0o755,b'',0,0),('dev/console',stat.S_IFCHR|0o600,b'',5,1),
        ('proc',stat.S_IFDIR|0o755,b'',0,0),('init',stat.S_IFREG|0o755,init.read_bytes(),0,0)]
    initrd=output/'initramfs.cpio.gz';initrd.write_bytes(gzip.compress(linux.newc(entries),mtime=0))
    return initrd,dict(init_sha256=sha(init.read_bytes()),initramfs_sha256=sha(initrd.read_bytes()),
        host_guard_exit=guard.returncode,cc_sha256=sha(cc.read_bytes()),compile_command=command)


def capture_pair(qemu, image, kernel, initrd, board, directory, timeout, *, irq_trace=False):
    directory.mkdir()
    ends={};commands={};processes={};errors={};streams={};pending={};raw={};sent={};forward_errors=[]
    for name in ('hepta','linux'):
        host,guest=socket.socketpair();host.setblocking(False);ends[name]=(host,guest)
        pending[name]=bytearray();raw[name]=bytearray();sent[name]=0;streams[name]=bytearray()
    ports=[]
    for name,port in (('owner','e8'),('pci','ea'),('mcast','eb'),('diag' if irq_trace else 'burst','ec'),('completion','ed')):
        ports += ['-chardev','file,id='+name+',path='+str(directory/(name+'.bin')),
                  '-device','isa-debugcon,iobase=0x'+port+',chardev='+name]
    common=[str(qemu),'-machine',board,'-cpu','qemu64','-smp','1','-accel','tcg','-nodefaults',
        '-display','none','-monitor','none','-no-reboot','-device','isa-debug-exit,iobase=0xf4,iosize=0x4']
    commands['hepta']=common+['-m','64M','-serial','none','-debugcon','stdio','-global','isa-debugcon.iobase=0xe9',
        '-netdev',f'socket,id=n0,fd={ends["hepta"][1].fileno()}',
        '-device','e1000,netdev=n0,mac=52:54:00:12:34:56,addr=3,romfile=', '-kernel',str(image),*ports]
    if irq_trace: commands['hepta'] += ['-d','int','-D',str(directory/'hepta.trace.log')]
    commands['linux']=common+['-m','128M','-serial','stdio',
        '-netdev',f'socket,id=n0,fd={ends["linux"][1].fileno()}',
        '-device','e1000,netdev=n0,mac=52:54:00:12:34:57,addr=3,romfile=',
        '-kernel',str(kernel),'-initrd',str(initrd),'-append','console=ttyS0 panic=-1 rdinit=/init']
    start=time.monotonic();timed_out=False;selector=selectors.DefaultSelector();wire_open=set(ends)
    try:
        for name in ('hepta','linux'):
            (directory/(name+'.command.json')).write_text(json.dumps(commands[name],indent=2)+'\n')
            errors[name]=(directory/(name+'.stderr')).open('wb')
            processes[name]=subprocess.Popen(commands[name],stdout=subprocess.PIPE,stderr=errors[name],
                pass_fds=(ends[name][1].fileno(),))
            ends[name][1].close()
            selector.register(processes[name].stdout,selectors.EVENT_READ,('stdout',name))
            selector.register(ends[name][0],selectors.EVENT_READ,('wire',name))
        while selector.get_map():
            remaining=timeout-(time.monotonic()-start)
            if remaining<=0:timed_out=True;break
            for key,events in selector.select(min(0.1,remaining)):
                kind,name=key.data
                if kind=='stdout':
                    data=os.read(key.fileobj.fileno(),65536)
                    if data:streams[name].extend(data)
                    else:selector.unregister(key.fileobj)
                    continue
                other='linux' if name=='hepta' else 'hepta'
                if events&selectors.EVENT_WRITE and pending[name]:
                    try:n=key.fileobj.send(pending[name])
                    except (BrokenPipeError,ConnectionResetError) as exc:
                        forward_errors.append(dict(destination=name,error=repr(exc),pending_bytes=len(pending[name])))
                        n=0
                        if name in wire_open:wire_open.remove(name);selector.unregister(key.fileobj)
                    if n:del pending[name][:n];sent[name]+=n
                    if name in wire_open and not pending[name]:selector.modify(key.fileobj,selectors.EVENT_READ,('wire',name))
                if events&selectors.EVENT_READ and name in wire_open:
                    try:data=key.fileobj.recv(65536)
                    except ConnectionResetError:data=b''
                    if not data:wire_open.remove(name);selector.unregister(key.fileobj);continue
                    raw[name].extend(data)
                    pending[other].extend(data)
                    if other in wire_open:selector.modify(ends[other][0],selectors.EVENT_READ|selectors.EVENT_WRITE,('wire',other))
        if timed_out:
            for proc in processes.values():
                if proc.poll() is None:proc.kill()
        exits={name:proc.wait(timeout=3) for name,proc in processes.items()}
    finally:
        for proc in processes.values():
            if proc.poll() is None:proc.kill();proc.wait(timeout=3)
            proc.stdout.close()
        selector.close()
        for pair in ends.values():
            for sock in pair:sock.close()
        for file in errors.values():file.close()
        for name in ends:
            (directory/(name+'.stdout')).write_bytes(streams[name])
            (directory/(name+'-to-peer.stream')).write_bytes(raw[name])
    return dict(board=board,exits=exits,timed_out=timed_out,seconds=time.monotonic()-start,
        forwarded_bytes=sent,pending_bytes={k:len(v) for k,v in pending.items()},forward_errors=forward_errors,
        serial=streams['hepta'].decode(errors='replace'),commands=commands)


def frames(path):
    raw=path.read_bytes();result=[];at=0
    while at+4<=len(raw):
        n=struct.unpack_from('!I',raw,at)[0]
        assert 14<=n<=65536,(path,n)
        if at+4+n>len(raw):break
        result.append(raw[at+4:at+4+n]);at+=4+n
    return result,len(raw)-at


def check_link_ready(observations):
    ready = [item for item in observations if item.get('kind') == 'link-ready']
    assert len(ready) == 1, ready
    ready = ready[0]
    assert set(ready) == {'kind', 'name', 'flags', 'observations',
                          'poll_nanoseconds', 'maximum_observations'}
    assert ready['name'] == 'eth0' and ready['flags'] & 0x41 == 0x41
    assert 1 <= ready['observations'] <= ready['maximum_observations'] == 100
    assert ready['poll_nanoseconds'] == 100_000_000
    socket_calls = [item for item in observations if item.get('name') == 'socket-tcp6']
    assert len(socket_calls) == 1
    assert observations.index(ready) < observations.index(socket_calls[0])
    return ready


def assess(directory,row):
    """Observe original files before deriving any expected packet or state."""
    input_frames,partial_in=frames(directory/'linux-to-peer.stream')
    output_frames,partial_out=frames(directory/'hepta-to-peer.stream')
    owner_raw=(directory/'owner.bin').read_bytes();completion_raw=(directory/'completion.bin').read_bytes()
    raw_linux=(directory/'linux.stdout').read_bytes()
    observations=[json.loads(line.split(MARKER,1)[1]) for line in raw_linux.splitlines() if MARKER in line]
    row.update(linux_observations=observations,linux_frames=len(input_frames),hepta_frames=len(output_frames),
        wire=[dict(direction=direction,index=i,hex=frame.hex(),sha256=sha(frame))
              for direction,values in (('linux-to-hepta',input_frames),('hepta-to-linux',output_frames))
              for i,frame in enumerate(values)],
        partial_wire_bytes=[partial_in,partial_out],owner_raw_sha256=sha(owner_raw),
        completion_raw_sha256=sha(completion_raw))
    row['linux_link_ready'] = check_link_ready(observations)
    # A Linux Ethernet multicast not selected by the guest NIC never invokes the owner.
    # Determine processed RX frames from actual completion counts and owner records;
    # for this static IPv6 setup only unicast and the configured solicited-node group
    # are selected. All original wire frames remain retained regardless of selection.
    selected=[f for f in input_frames if f[:6] in (tcp.MAC,bytes.fromhex('3333ff000002'),b'\xff'*6)]
    state=tcp.model(b'',2048,tcp.fresh(device.ISS))[2]
    wanted=[(0,state)];expected_outputs=[]
    for f in selected:
        status,wire,state=endpoint.model(f,2048,state);wanted.append((status,state))
        if wire:expected_outputs.append(wire)
    row['selected_linux_frames']=len(selected)
    row['owner_records']=[]
    for offset in range(0,len(owner_raw)-675,676):
        raw=owner_raw[offset:offset+676];i=offset//676;result=struct.unpack_from('<I',raw)[0]
        expected=wanted[i] if i<len(wanted) else None
        row['owner_records'].append(dict(index=i,result=result,state_hex=raw[20:660].hex(),
            guards_intact=raw[4:20]==b'\x96'*16 and raw[660:]==b'\x69'*16,
            matches=expected is not None and expected==(result,raw[20:660])))
    row['completions']=[list(struct.unpack_from('<11Q',completion_raw,offset))
                       for offset in range(0,len(completion_raw)-87,88)]
    row['wire_exact']=output_frames==expected_outputs
    row['expected_hepta_frames']=len(expected_outputs)
    row['pci']=device.pci_test.observe(directory/'pci.bin',0)
    row['multicast']=ndp.observe_mcast(directory/'mcast.bin')
    burst=(directory/'burst.bin').read_bytes()
    row['burst_records']=[list(struct.unpack_from('<5I',burst,offset)) for offset in range(4,len(burst)-19,20)] if burst[:4]==b'BUR1' else []
    row['maximum_completed_rx_descriptors']=max((r[4].bit_count() for r in row['burst_records']),default=0)
    assert not row['timed_out'] and row['exits']=={'hepta':33,'linux':33},('VM exits',row['exits'],row['serial'])
    assert not partial_in and not partial_out and not row['forward_errors']
    assert not any(row['pending_bytes'].values())
    summaries=[v for v in observations if v.get('kind')=='summary']
    assert summaries==[dict(kind='summary',status='PASS',rounds=5,echoed_bytes=sum(SIZES),eof=True,close=0,socket_implementation='upstream-linux')]
    echoes=[v for v in observations if v.get('kind')=='echo']
    assert echoes==[dict(kind='echo',round=i,bytes=n,all_bytes_match=True) for i,n in enumerate(SIZES)]
    syscalls=[v for v in observations if v.get('kind')=='syscall']
    for name in ('connect','shutdown-write','recvfrom-eof','close-tcp6'):
        calls=[v for v in syscalls if v['name']==name]
        assert len(calls)==1 and calls[0]['result']==0, (name,calls)
    assert next(v for v in syscalls if v['name']=='recvfrom-eof')['requested']==512
    for round,n in enumerate(SIZES):
        for name in ('sendto','recvfrom'):
            calls=[v for v in syscalls if v['name']==name and v['round']==round]
            done=0
            for call in calls:
                assert call['requested']==n-done and 0<call['result']<=n-done
                done+=call['result']
            assert done==n,(name,round,done)
    identities=[v for v in observations if v.get('kind')=='identity']
    assert len(identities)==1 and identities[0]['pid']==1 and identities[0]['kernel'].startswith('7.3.4')
    assert len(owner_raw)==676*len(wanted) and all(r['matches'] and r['guards_intact'] for r in row['owner_records'])
    assert state[4]==tcp.CLOSED and tcp.valid_state(state)
    assert len(completion_raw)==88*len(selected) and row['wire_exact']
    assert row['serial'][9:]=='R'+''.join('d' if v in (0,BAD) else '.' for v,s in wanted[1:])+'P'
    tx_count=0
    for i,record in enumerate(row['completions']):
        index,rx,tx,tx_result,released,desc,rdh,rdt,tdh,tdt,phase=record
        had_reply=wanted[i+1][0] not in (0,BAD);tx_count+=had_reply
        assert (index,rx,tx,tx_result,released,desc)==(i,i%16,tx_count%16,int(had_reply),1,0)
        assert rdt==i%16 and tdh==tdt==tx_count%16 and phase==wanted[i+1][1][4]
        assert 0<=rdh<16
    assert row['completions'][-1][-1]==tcp.CLOSED
    assert row['pci']['mismatches']==0 and len(row['pci']['calls'])==10
    assert row['multicast']['all_match'] and row['multicast']['calls']==6
    row.update(status='PASS',native_closed_after_descriptor_release=True,linux_socket_success=True)


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--linux-root',type=Path,required=True);ap.add_argument('--kernel-build',type=Path,required=True)
    ap.add_argument('--qemu',type=Path,required=True);ap.add_argument('--qemu-binary',type=Path,required=True)
    ap.add_argument('--core-compiler',type=Path,required=True);ap.add_argument('--kernel-compiler-dir',type=Path,required=True)
    ap.add_argument('--board',action='append',choices=('pc','q35'));ap.add_argument('--timeout',type=int,default=30)
    ap.add_argument('--output',type=Path,required=True)
    args=ap.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.actual-linux-tcp-peer.v1',status='FAIL',full_linux_acceptance='HOLD',
        host_backend='AF_UNIX socketpair framed Ethernet relay',host_packet_synthesis=False,
        host_packet_throttling=False,hepta_socket_syscall_abi=False,automatic_hepta_retransmission=False,
        polling_only=True,single_connection=True,application_payload_lengths=SIZES,runs=[])
    dependencies=(INIT,COMPLETION,BURST,BOOT,LINKER,QUEUE,endpoint.SOURCE,device.ADAPTER,
        ndp.PCI,ndp.MCAST,ndp.PCI_OBSERVER,ndp.MCAST_OBSERVER,Path(__file__).resolve())
    frozen={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in dependencies}
    report['source_inputs']=frozen
    def save(): (out/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    try:
        source,build=args.linux_root.resolve(),args.kernel_build.resolve()
        assert linux.git(source,'rev-parse','HEAD')==linux.LINUX_COMMIT
        identity=linux.present_source_identity(source)
        identity_path=out/'linux-source-identity.json.gz'
        identity_path.write_bytes(gzip.compress(json.dumps(identity,sort_keys=True).encode(),mtime=0))
        report['linux_source']=dict(commit=linux.LINUX_COMMIT,tree=linux.git(source,'rev-parse','HEAD^{tree}'),
            materialized_files=identity['materialized_files'],all_present_files_match=True,
            identity_file_sha256=sha(identity_path.read_bytes()))
        config=(build/'.config').read_text().splitlines()
        for key in ('NET','INET','IPV6','PCI','E1000','PROC_FS','SYSCTL','X86_IOPL_IOPERM'):
            assert 'CONFIG_'+key+'=y' in config,key
        assert sha(args.qemu_binary.read_bytes())==linux.QEMU_SHA256
        assert sha(args.core_compiler.read_bytes())==CORE_SHA
        report['kernel_compiler']=validate_compiler(args.kernel_compiler_dir)
        kernel=build/'arch/x86/boot/bzImage'
        report['executables']={str(p):sha(p.read_bytes()) for p in
            (args.qemu,args.qemu_binary,args.core_compiler,kernel,build/'.config')}
        table={f[2]:int(f[0]) for line in (source/'arch/x86/entry/syscalls/syscall_64.tbl').read_text().splitlines()
               if len(f:=line.split())>=3 and f[0].isdigit() and f[1] in ('64','common')}
        numbers=dict(write=1,close=3,ioctl=16,pause=34,nanosleep=35,getpid=39,socket=41,connect=42,sendto=44,
            recvfrom=45,shutdown=48,setsockopt=54,exit=60,uname=63,mount=165,ioperm=173,openat=257)
        assert all(table[k]==v for k,v in numbers.items());report['syscall_numbers']=numbers
        initrd,report['linux_init']=build_init(out)
        image,report['hepta_image']=build_subject(out/'hepta-image',args.core_compiler,args.kernel_compiler_dir)
        for board in args.board or ('pc','q35'):
            row=dict(status='FAIL',board=board);report['runs'].append(row);save()
            directory=out/board
            try:
                row.update(capture_pair(args.qemu,image,kernel,initrd,board,directory,args.timeout));assess(directory,row)
            except Exception as exc:row['error']=repr(exc)
            save()
            print(board,row['status'],row.get('exits'),row.get('error'),flush=True)
        assert all(r['status']=='PASS' for r in report['runs'])
        assert {str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in dependencies}==frozen
        assert all(sha(Path(p).read_bytes())==digest for p,digest in report['executables'].items())
        report.update(status='PASS',inputs_reread_unchanged=True)
    except Exception as exc:report['error']=repr(exc)
    finally:save()
    print(json.dumps({k:report.get(k) for k in ('status','error')}),flush=True)
    return 0 if report['status']=='PASS' else 1

if __name__=='__main__': raise SystemExit(main())
