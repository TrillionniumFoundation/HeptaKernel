#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Byte-format observer for private RWF transactions, separate from semantics.

This predicts only the retained ordinary owner/RAM wire format and its staging
effects. The caller's result, complete canonical file graph and all user pages
are checked separately by the independent word-at-a-time semantic model.
"""
import struct
import author_disk_init_owned_piov2 as layout
from disk_init_owned_iovec_model import PAGE,U64
from test_guest_open_native import words


class RwfScratch:
    def __init__(self,writing,fd,offset,flags,store,get,read):
        self.writing,self.fd,self.offset,self.flags=writing,fd&0xffffffff,offset,flags&0xffffffff
        self.store,self.get,self.read=store,get,read

    def put(self,at,*values):self.store(at,words(*values))

    def prepare(self,count,state):
        tx,plan=layout.TRANSACTION_AT,layout.OWNER_PLAN_AT
        fdgen,obj=struct.unpack_from('<2Q',state,32*self.fd)
        ofd=384+48*(obj-1)
        generation,inode,cursor,mode,persistent,refs=struct.unpack_from('<6Q',state,ofd)
        ib=768+4112*(inode-1)
        inode_generation,size=struct.unpack_from('<2Q',state,ib)
        self.put(tx,0,6 if self.writing else 5,self.fd,count,self.offset,self.flags)
        self.put(plan,0,0,0,self.fd,fdgen,obj,generation,inode,mode,persistent,cursor,inode_generation)
        self.put(layout.RAM_WORK_AT,inode_generation,size,min(cursor,PAGE))
        self.store(layout.RAM_WORK_AT+24,state[ib+16:ib+4112])
        if self.offset==U64 and count and generation==U64:
            self.store(plan,bytes(96));self.put(plan+8,-75);return -75
        position=cursor if self.offset==U64 else self.offset
        appending=self.flags&0x10 or persistent and not self.flags&0x20
        if self.writing and appending:position=size
        self.put(plan+16,position)
        self.put(plan+4216,self.flags,self.offset)
        return 0

    def ram(self,count,stage):
        request,work,reply=layout.RAM_REQUEST_AT,layout.RAM_WORK_AT,layout.RAM_REPLY_AT
        generation,size,cursor=(self.get(work+n) for n in (0,8,16))
        position=self.get(layout.OWNER_PLAN_AT+16)
        self.put(request,8 if self.writing else 7,self.get(layout.TRANSACTION_AT+136),count,position)
        amount=min(count,max(0,(PAGE if self.writing else size)-position))
        if self.writing:
            self.store(request+32,stage[:count])
            assert amount==count and generation<U64
            if position>size:self.store(work+24+size,bytes(position-size))
            self.store(work+24+position,stage[:count])
            generation+=int(bool(count));size=max(size,position+count)
            self.put(work,generation,size,cursor)
        else:
            self.store(reply+32,self.read(work+24+position,amount))
        self.put(reply,0,amount,cursor,generation)
        return amount

    def admission(self,scalar,state,stage):
        if self.flags&~0x1ff:return -95,stage
        if self.flags&0x30==0x30:return -22,stage
        if self.flags&0xc8:return -95,stage
        count=struct.unpack_from('<Q',scalar,40)[0]
        error=self.prepare(count,state)
        if error:return error,stage
        if self.writing:
            position=self.get(layout.OWNER_PLAN_AT+16)
            if position>=PAGE:return -28,stage
            if self.get(layout.TRANSACTION_AT+136)==U64:return -5,stage
            return min(count,PAGE-position),stage
        amount=self.ram(count,stage)
        return amount,self.read(layout.RAM_REPLY_AT+32,amount)+stage[amount:]

    def commit(self,scalar,state,stage):
        count=struct.unpack_from('<Q',scalar,128)[0]
        after=bytearray(state)
        if not count:
            if self.writing:
                position=self.get(layout.OWNER_PLAN_AT+16)
                size=self.get(layout.TRANSACTION_AT+152)
                if position>size:
                    inode=self.get(layout.TRANSACTION_AT+104)
                    ib=768+4112*(inode-1)
                    after[ib+16+size:ib+16+position]=bytes(position-size)
                    generation=struct.unpack_from('<Q',state,ib)[0]
                    struct.pack_into('<2Q',after,ib,generation+1,position)
            return -14,bytes(after),stage
        assert self.prepare(count,state)==0
        assert self.ram(count,stage)==count
        self.put(layout.TRANSACTION_AT,2)
        inode=self.get(layout.TRANSACTION_AT+104)
        if self.writing:
            ib=768+4112*(inode-1)
            after[ib:ib+16]=self.read(layout.RAM_WORK_AT,16)
            after[ib+16:ib+4112]=self.read(layout.RAM_WORK_AT+24,PAGE)
        if self.offset==U64:
            obj=struct.unpack_from('<Q',state,32*self.fd+8)[0]
            ofd=384+48*(obj-1)
            old_generation=struct.unpack_from('<Q',state,ofd)[0]
            position=self.get(layout.OWNER_PLAN_AT+16)
            struct.pack_into('<Q',after,ofd,old_generation+1)
            struct.pack_into('<Q',after,ofd+16,position+count)
        return count,bytes(after),stage
