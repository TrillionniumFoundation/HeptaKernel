#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Private-pipe framing and command-policy tests; no guests or native subjects."""
from __future__ import annotations
import argparse, io, json, os, sys, threading, time
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import test_task_pair_syscall32_guest as guest

SCHEMA='heptakernel.task-pair-syscall32-qmp-stdio-tests.v1'

def line(value):
    return json.dumps(value).encode()+b'\r\n'

def expect_error(kind,action):
    try:action()
    except kind:return
    raise AssertionError(('expected rejection',kind.__name__))

class ShortWriter(io.BytesIO):
    def write(self,raw):
        return super().write(raw[:1])

def run(output):
    output.mkdir(parents=True,exist_ok=False)
    rows=[]
    greeting=line({'QMP':{'version':{'qemu':{'major':10,'minor':0,'micro':13}},'capabilities':[]}})
    capabilities=line({'event':'TEST_EVENT'})+line({'return':{},'id':1})
    paused={'running':False,'status':'paused','singlestep':False}
    reply=line({'event':'TEST_EVENT'})+line({'return':paused,'id':2})
    wire=greeting+capabilities+reply
    reader_fd,peer_fd=os.pipe()
    reader=os.fdopen(reader_fd,'rb',buffering=0)
    writer=ShortWriter();capture=io.BytesIO()
    stream=guest.QMPStdio(reader,writer,capture)
    failures=[]
    def fragmented_peer():
        try:
            os.write(peer_fd,wire[:7])
            time.sleep(0.01)
            os.write(peer_fd,wire[7:])
        except BaseException as error:failures.append(repr(error))
        finally:os.close(peer_fd)
    peer=threading.Thread(target=fragmented_peer)
    peer.start()
    monitor=None
    try:
        monitor=guest.ReadOnlyQMP(stream,output/'fragmented-qmp.jsonl')
        assert monitor.command('query-status')==paused
        assert stream.readline()==b''
        assert capture.getvalue()==wire
        commands=[json.loads(raw) for raw in writer.getvalue().splitlines()]
        assert commands==[{'execute':'qmp_capabilities','id':1},{'execute':'query-status','id':2}]
        rows.append('fragmented greeting, coalesced event/reply lines, short writes and raw byte custody')
        before=writer.getvalue()
        for command in ('cont','human-monitor-command'):
            args={'command-line':'pmemsave 0x1000 4096 "/tmp/unexecuted.bin"'} if command=='human-monitor-command' else None
            expect_error(AssertionError,lambda c=command,a=args:monitor.command(c,a))
        expect_error(AssertionError,lambda:monitor.command('human-monitor-command',{'command-line':'set $rip=0'}))
        assert writer.getvalue()==before
        rows.append('resume, mutation and pre-stop memory capture rejected before pipe write')
    finally:
        peer.join(timeout=5)
        assert not peer.is_alive() and not failures,failures
        if monitor is not None:monitor.close()
        else:stream.close()

    for name,payload,expected in (
        ('partial JSON at EOF',b'{"return":',AssertionError),
        ('line byte bound',b'x'*64,AssertionError),
        ('read timeout',None,TimeoutError),
    ):
        reader_fd,peer_fd=os.pipe()
        stream=guest.QMPStdio(os.fdopen(reader_fd,'rb',buffering=0),io.BytesIO(),io.BytesIO(),
                             timeout=0.05,max_line_bytes=64)
        try:
            if payload is not None:
                os.write(peer_fd,payload);os.close(peer_fd);peer_fd=None
            expect_error(expected,stream.readline)
            rows.append(name+' rejected')
        finally:
            stream.close()
            if peer_fd is not None:os.close(peer_fd)

    for name,response in (
        ('QMP error response',{'error':{'class':'GenericError','desc':'fixture'},'id':1}),
        ('unmatched response ID at EOF',{'return':{},'id':2}),
    ):
        reader_fd,peer_fd=os.pipe()
        os.write(peer_fd,greeting+line(response));os.close(peer_fd)
        stream=guest.QMPStdio(os.fdopen(reader_fd,'rb',buffering=0),io.BytesIO(),io.BytesIO())
        expect_error(AssertionError,lambda:guest.ReadOnlyQMP(stream,output/(name.replace(' ','-')+'.jsonl')))
        assert stream.reader.closed and stream.writer.closed
        rows.append(name+' rejected and pipes closed')

    assert len(rows)==7
    report=dict(schema=SCHEMA,status='PASS',qmp_transport='stdio',cases=rows,
        source_inputs={str(p.relative_to(ROOT)):guest.identity(p)
            for p in (Path(__file__).resolve(),Path(guest.__file__).resolve())},
        native_subject_entries=0,guest_executions=0,privileged_host_executions=0)
    guest.write_json(output/'report.json',report)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(run(args.output.resolve()),sort_keys=True))

if __name__=='__main__':main()
