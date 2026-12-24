# SPDX-License-Identifier: GPL-2.0-only
"""Immutable bounded raw user syscall corpus and independent expected bytes."""
from __future__ import annotations
import struct
from test_linux_pipe_alias_v1_native import AliasModel, BYTES as ALIAS_BYTES, OPEN,CLOSE,READ,WRITE,DUP,DUP2,ERR,M64
from test_linux_pipe_owner_v1_native import PAGE
from test_linux_pipe_poll_snapshot_v1_native import model as poll_model
USER_BASE=0x40001000
META=0x40002000
POLL=0x40002010
BAD=0x40004000
WINDOW=8192
CTX=59112
MASK32=(1<<32)-1
EVENTS=0x145
SCENARIO=[
 ('bad-pipe2',293,BAD,2048,0,-14,None,True),
 ('bad-flags',293,META,0x80000000,0,-22,None,True),
 ('cross-window-pipe2',293,0x40002ffc,2048,0,-14,None,False),
 ('pipe2',293,META,2048,0,0,None,True),
 ('private-one-pipe-cap',293,META,2048,0,-24,None,False),
 ('reader-empty',7,POLL,1,0,0,('poll',0,0),True),
 ('writer-ready',7,POLL,1,0,1,('poll',1,0x104),True),
 ('bad-write-window',1,1,BAD,PAGE,-14,None,True),
 ('cross-window-write',1,1,0x40002fff,PAGE,-14,None,False),
 ('write-page',1,1,USER_BASE,PAGE,PAGE,('fill',0x58),True),
 ('bad-read-window',0,0,BAD,PAGE,-14,None,True),
 ('cross-window-read',0,0,0x40002fff,PAGE,-14,None,False),
 ('bad-fd-before-window',0,7,BAD,PAGE,-9,None,True),
 ('dup-reader',32,0,0,0,2,None,True),
 ('dup2-self',33,2,2,0,2,None,True),
 ('close-original-reader',3,0,0,0,0,None,True),
 ('read-alias',0,2,USER_BASE,PAGE,PAGE,('read',0x58),True),
 ('empty-active-eagain',0,2,USER_BASE,PAGE,-11,None,True),
 ('write-second',1,1,USER_BASE,PAGE,PAGE,('fill',0x59),True),
 ('dup2-vacant-writer',33,1,3,0,3,None,True),
 ('close-original-writer',3,1,0,0,0,None,True),
 ('reader-data-no-hup',7,POLL,1,0,1,('poll',2,0x41),True),
 ('replace-last-writer',33,2,3,0,3,None,True),
 ('reader-data-and-hup',7,POLL,1,0,1,('poll',2,0x51),True),
 ('read-data-hup',0,3,USER_BASE,PAGE,PAGE,('read',0x59),True),
 ('reader-drained-hup',7,POLL,1,0,1,('poll',2,0x10),True),
 ('read-eof',0,3,USER_BASE,PAGE,0,None,True),
 ('close-alias2',3,2,0,0,0,None,True),
 ('poll-closed',7,POLL,1,0,1,('poll',2,0x20),True),
 ('poll-negative',7,POLL,1,0,0,('poll',-1,0),True),
 ('bad-poll-window',7,BAD,1,0,-14,None,True),
 ('close-last-reader',3,3,0,0,0,None,True),
 ('pipe2-again',293,META,2048,0,0,None,True),
 ('unsupported-partial',1,1,USER_BASE,17,-95,None,False),
 ('close-last-reader-empty',3,0,0,0,0,None,True),
 ('epipe-return-only',1,1,USER_BASE,PAGE,-32,('fill',0x5a),True),
 ('close-last-writer',3,1,0,0,0,None,True),
 ('unknown-syscall',9999,0,0,0,-38,None,True),
]
def user_action(user,action):
    if action is None:return
    if action[0]=='fill':user[:PAGE]=bytes([action[1]])*PAGE
    elif action[0]=='poll':struct.pack_into('<ihh',user,POLL-USER_BASE,action[1],EVENTS,0x7777)
    elif action[0]=='read':user[:PAGE]=bytes([0xa5])*PAGE
    else:raise AssertionError(action)

def frame(nr,a,b,c):
    raw=bytearray(160)
    struct.pack_into('<3Q',raw,72,a,b,c)
    struct.pack_into('<6Q',raw,112,nr,0x40000010,0x43,0x202,0x40003000,0x3b)
    return bytes(raw)

class GuestModel:
    def __init__(self):
        self.alias=AliasModel();self.user=bytearray(WINDOW)
    def context(self):
        return self.alias.bytes()+bytes(CTX-ALIAS_BYTES)
    def valid(self,ptr,count):
        return USER_BASE<=ptr<=USER_BASE+WINDOW-count
    def native(self,op,fd,target=0,mode=0,payload=None):
        a=self.alias
        status,r=a.step(op,fd,a.rows[fd][0],target,a.rows[target][0] if op==DUP2 else 0,a.epoch,mode,payload or bytes(PAGE))
        return (status if status<1<<63 else status-(1<<64)),r
    def step(self,nr,a,b,c):
        fd=a&MASK32
        if nr==293:
            if b&MASK32!=2048:return -22
            if not self.valid(a,8):return -14
            if any(r[1] for r in self.alias.rows):return -24
            assert self.native(OPEN,0,mode=1)[0]==0 and self.native(OPEN,1,mode=2)[0]==0
            # Exact anonymous pipe creation initializes both f_pipe=0 and
            # w_counter=1, unlike opening a named FIFO twice.
            assert self.alias.owner.wgen==2 and self.alias.owner.rows[0][4]==1
            self.alias.owner.wgen=1;self.alias.owner.rows[0][4]=0
            struct.pack_into('<ii',self.user,a-USER_BASE,0,1);return 0
        if nr in (0,1):
            if fd>=8 or not (self.alias.rows[fd][2]&(1 if nr==0 else 2)):return -9
            if c!=PAGE:return -95
            if not self.valid(b,PAGE):return -14
            off=b-USER_BASE
            st,r=self.native(READ if nr==0 else WRITE,fd,payload=bytes(self.user[off:off+PAGE]))
            if st:return st
            count=struct.unpack_from('<Q',r,16)[0]
            if nr==0 and count:self.user[off:off+count]=r[32:32+count]
            return count
        if nr in (3,32,33):
            if fd>=8 or not self.alias.rows[fd][2]:return -9
            t=b&MASK32 if nr==33 else 0
            if t>=8:return -9
            st,r=self.native({3:CLOSE,32:DUP,33:DUP2}[nr],fd,target=t)
            if st:return st
            return struct.unpack_from('<Q',r,16)[0]
        if nr==7:
            if b!=1 or c&MASK32:return -95
            if not self.valid(a,8):return -14
            off=a-USER_BASE;fd,events,_=struct.unpack_from('<ihh',self.user,off)
            if fd<0:mask=0
            elif fd>=8 or not self.alias.rows[fd][2]:mask=0x20
            else:mask=poll_model(self.alias.snap(fd))[1] & ((events&0xffff)|0x18)
            struct.pack_into('<H',self.user,off+6,mask)
            return int(bool(mask))
        return -38
