#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Real physical 327 adoption + selected default-route arm from CPL3."""
from __future__ import annotations
import argparse,json,socket,struct,subprocess,sys,time
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_directory_workspace327_owner_v2_adoption_guest as prev
import directory_route_physical_cpl3_profiles_qualify as qualifier
from test_guest_disk_init_workspace_lease_v1 import HardwareBreakpoints
L=prev.L
identity,write=prev.identity,prev.write
def capture_stop(monitor,out,kind,index,symbol):
    out.mkdir()
    cpu=prev.support.cpu_registers(monitor.human('info registers'))
    assert cpu['rip']==symbol and cpu['cpl']==0 and cpu['cr3']==L.IMAGES[0]
    assert not monitor.command('query-status')['running']
    frame=monitor.physical(0x4f3108)[0]
    assert frame==0x260000-160
    spans=dict(context=(L.CONTEXTS[0],123040),workspace=(L.PAYLOAD_GUARDS[0],L.PAYLOAD_BYTES+8192),
        state=(L.LEASE_STATE,256),config=(L.LEASE_CONFIG,128),root0=(L.IMAGES[0],24576),root1=(L.IMAGES[1],24576),
        control=(L.CONTROL,4096),raw=(frame,160))
    result={n:monitor.dump(a,z,out/(n+'.bin')) for n,(a,z) in spans.items()}
    ctx=(out/'context.bin').read_bytes();frames=struct.unpack_from('<6Q',ctx,41088)
    for i,f in enumerate(frames):result[f'user-{i}']=monitor.dump(f,4096,out/f'user-{i}.bin')
    return dict(kind=kind,index=index,cpu=cpu,dumps=result)

def transfer_stop(monitor,out,tag,symbol):
    out.mkdir()
    cpu=prev.support.cpu_registers(monitor.human('info registers'))
    assert cpu['rip']==symbol and cpu['cpl']==0 and cpu['cr3']==L.IMAGES[0]
    assert not monitor.command('query-status')['running']
    assert cpu['rax']==((-22 if tag==71 else -5)&((1<<64)-1))
    spans=dict(plan=(L.CONTROL+1024,192),request=(L.CONTROL+1280,64),stage=(0x2d0000,4096),
        state=(L.LEASE_STATE,256),root0=(L.IMAGES[0],24576),root1=(L.IMAGES[1],24576),
        context=(L.CONTEXTS[0],65600),context1=(L.CONTEXTS[1],65600))
    result={n:monitor.dump(a,z,out/(n+'.bin')) for n,(a,z) in spans.items()}
    for i,n in enumerate(('context','context1')):
        frame=struct.unpack_from('<Q',(out/(n+'.bin')).read_bytes(),41104)[0]
        result[f'data-{i}']=monitor.dump(frame,4096,out/f'data-{i}.bin')
    return dict(tag=tag,cpu=cpu,dumps=result)

def run(build,out,qemu,board,trace=False):
    assert not out.exists();out.mkdir()
    qualification=json.loads((build/'qualification.json').read_bytes());assert qualification['status']=='PASS'
    image=build/'image.elf32';disk=build/'disk.ext2';assert identity(image)==qualification['converted']
    disk_before=identity(disk);disk.chmod(0o400)
    qp,qc=socket.socketpair();gp,gc=socket.socketpair();bus='pci.0' if board=='pc' else 'pcie.0'
    commands=[str(qemu),'-machine',board,'-accel','tcg','-cpu','qemu64','-smp','1','-m','128M',
       '-nodefaults','-no-user-config','-display','none','-serial','none','-no-reboot','-S','-kernel',str(image),
       '-blockdev',json.dumps(dict(driver='file',filename=str(disk),**{'node-name':'disk-file','read-only':True})),
       '-blockdev',json.dumps(dict(driver='raw',file='disk-file',**{'node-name':'disk','read-only':True})),
       '-device','virtio-blk-pci-transitional,drive=disk,num-queues=1,queue-size=1024,vectors=0,bus='+bus+',addr=4',
       '-chardev','socket,id=qmp,fd='+str(qc.fileno()),'-mon','chardev=qmp,mode=control',
       '-chardev','file,id=debug,path='+str(out/'debug.log'),'-device','isa-debugcon,iobase=0xe9,chardev=debug',
       '-d','int','-D',str(out/'hardware.log')]
    if trace:commands+=['-chardev','socket,id=gdb,fd='+str(gc.fileno()),'-gdb','chardev:gdb']
    profile=json.loads((build/'profile.json').read_bytes());count=len(profile['requests']);assert 0<count<=8
    record=dict(status='FAIL',board=board,command=commands,timeout=600,guest_started=False,profile=profile)
    proc=monitor=debugger=None
    try:
        with (out/'qemu.stdout').open('wb') as stdout,(out/'qemu.stderr').open('wb') as stderr:
            proc=subprocess.Popen(commands,stdout=stdout,stderr=stderr,pass_fds=(qc.fileno(),gc.fileno()) if trace else (qc.fileno(),));record['guest_started']=True
            qc.close();monitor=prev.support.QMP(qp,out/'qmp.jsonl')
            assert not monitor.command('query-status')['running']
            gc.close()
            if trace:
                debugger=HardwareBreakpoints(gp,out/'hardware-breakpoints.jsonl')
                parsed=qualifier.elf((build/'image.elf64').read_bytes())
                stops={n:parsed['symbols'][n]['value'] for n in ('directory_route_select_call','callback_finish_restore_frame_site')}
                record['live_capture_stops']=[]
                record['live_transfer_stops']=[]
                if 'directory_transfer_control_71_returned' in parsed['symbols']:
                    for tag in range(71,75):
                        symbol=parsed['symbols'][f'directory_transfer_control_{tag}_returned']['value']
                        debugger.add(symbol);reply=debugger.continue_to_stop()
                        point=transfer_stop(monitor,out/f'transfer-{tag}',tag,symbol);point['reply']=reply
                        record['live_transfer_stops'].append(point);debugger.remove(symbol)
                for i in range(count+1):
                    for kind in (('entry','return') if i<count else ('entry',)):
                        symbol=stops['directory_route_select_call' if kind=='entry' else 'callback_finish_restore_frame_site']
                        debugger.add(symbol);reply=debugger.continue_to_stop()
                        point=capture_stop(monitor,out/f'{i}-{kind}',kind,i,symbol);point['reply']=reply
                        record['live_capture_stops'].append(point)
                        debugger.remove(symbol)
                debugger.continue_without_stop()
            else:
                gp.close();monitor.command('cont')
            deadline=time.monotonic()+600
            while time.monotonic()<deadline:
                if proc.poll() is not None:
                    record['unexpected_exit']=proc.returncode;raise RuntimeError('QEMU exited before terminal observation')
                log=(out/'debug.log').read_bytes()
                if log in (b'D327ROUTEDONE\n',b'D327ROUTEFAIL\n',b'D327FAIL\n'):
                    monitor.command('stop');cpu=prev.support.cpu_registers(monitor.human('info registers'))
                    if cpu['hlt'] and not cpu['smm']:break
                    monitor.command('cont')
                time.sleep(.1)
            else:raise TimeoutError('terminal guest marker/halt')
            record['cpu']=cpu;record['terminal_marker']=log.decode().strip()
            spans=dict(prev.SPANS,context=(L.CONTEXTS[0],123040),disk=(0x800000,4194304),route_stack=(0x220000,262144),context1=(L.CONTEXTS[1],122880),control_stage=(0x2d0000,4096))
            record['dumps']={name:monitor.dump(addr,size,out/(name+'.bin')) for name,(addr,size) in spans.items()}
            ctx=(out/'context.bin').read_bytes()
            frames=struct.unpack_from('<6Q',ctx,41088)
            record['frames']=frames
            if all(0xc01000<=f<0x4000000 and f%4096==0 for f in frames):
                for i,f in enumerate(frames):record['dumps'][f'user-{i}']=monitor.dump(f,4096,out/f'user-{i}.bin')
            monitor.command('quit');proc.wait(timeout=20)
            assert identity(disk)==disk_before
            record['terminal_observed']=True
            record['status']='TERMINAL_DUMPED'
    except BaseException as e:
        record['error']=repr(e);raise
    finally:
        if proc is not None and proc.poll() is None:proc.kill();proc.wait(timeout=20)
        if debugger is not None:assert debugger.data_writes==0;debugger.close()
        if monitor is not None:monitor.close()
        else:qp.close();qc.close()
        write(out/'report.json',record)
    return record
if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('build','output','qemu'):p.add_argument('--'+k,required=True)
    p.add_argument('--board',choices=('pc','q35'),default='pc');p.add_argument('--trace',action='store_true');a=p.parse_args()
    qemu=Path(a.qemu).resolve();prev.q.qemu_qualification(qemu,qemu.parent/'usr/bin/qemu-system-x86_64')
    r=run(Path(a.build).resolve(),Path(a.output).resolve(),qemu,a.board,a.trace)
    print(r['terminal_marker'])
