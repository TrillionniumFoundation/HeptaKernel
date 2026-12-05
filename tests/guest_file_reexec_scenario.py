# SPDX-License-Identifier: GPL-2.0-only
"""Independent state model for alpha -> beta -> alpha actual execve."""
from guest_file_exec_scenario import (Model,words,PIN_MAGIC,PATH,BETA,ARGV,CLO,
    prefix,advance,close_exec,encode)


def row(kind,nr,a=0,b=0,c=0,d=0,result=0,payload=b''):
    return kind,nr,a,b,c,d,result,payload


def parent_first(child,refusal=False):
    result=[row('fcntl',72,1,1,result=-9),row('fcntl',72,3,1,result=-9),row('fcntl',72,5,1,result=-9),
        row('seek',8,2,0,1,result=2),row('seek',8,4,0,1,result=3),row('seek',8,6,0,1),
        row('pwrite',18,2,0x600000,len(child),0,len(child),child),row('truncate',77,2,len(child)),
        row('open',257,-100,PATH,1,result=-26),row('exec',59,BETA,ARGV,0,result=-26),row('close',3,2),
        row('open',257,-100,PATH,CLO,result=0)]
    if refusal:result.extend((row('exec',59,BETA,ARGV,0,result=-5),row('fcntl',72,0,1,result=1),row('seek',8,6,0,1)))
    return result+[row('exec',59,BETA,ARGV)]


def child_calls(refusal=False):
    result=[row('fcntl',72,0,1,result=-9),row('fcntl',72,2,1,result=-9),
        row('seek',8,4,0,1,result=3),row('seek',8,6,0,1),row('open',257,-100,BETA,1,result=-26),
        row('open',257,-100,BETA,512,result=-26),row('open',257,-100,PATH,1,result=0),
        row('pwrite',18,0,0x600800,1,0,1,b'!'),row('exec',59,PATH,ARGV,result=-26),row('close',3,0),
        row('exec',59,PATH,ARGV,result=-8),row('open',257,-100,PATH,2,result=0),
        row('pwrite',18,0,0x600800,1,0,1,b'\x7f'),row('close',3,0),row('open',257,-100,PATH,CLO,result=0)]
    if refusal:result.extend((row('exec',59,PATH,ARGV,result=-5),row('fcntl',72,0,1,result=1),row('seek',8,4,0,1,result=3)))
    return result+[row('exec',59,PATH,ARGV)]


def parent_final():
    return [row('fcntl',72,0,1,result=-9),row('fcntl',72,6,1),row('seek',8,4,0,1,result=3),row('seek',8,6,0,1),
        row('open',257,-100,PATH,1,result=-26),row('open',257,-100,PATH,512,result=-26),
        row('open',257,-100,BETA,1,result=0),row('write',1,0,0x600800,4,0,4,b'TAIL'),row('dup',32,6,result=1),
        row('seek',8,6,9,0,result=9),row('seek',8,1,0,1,result=9),row('seek',8,4,0,1,result=3),row('exit',60,0)]


def expected_state(parent,child,refusal=0):
    model=Model();generation=1;active=0
    trace=prefix(parent)+[row('exec',59,PATH,ARGV)]+parent_first(child,refusal==2)+child_calls(refusal==3)+parent_final()
    for call in trace:
        if call[0]=='exec' and call[6]==0:
            close_exec(model);generation+=1;active=2 if call[2]==BETA else 1
        else:advance(model,call)
    assert generation==4 and active==1
    return encode(model,generation,active),trace
