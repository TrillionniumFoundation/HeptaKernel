#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent finite canonical graph model for duplicate-from-minimum."""
from test_guest_open_seek_native import Model as Original
U64=(1<<64)-1


class Model(Original):
    def dupfd(self,fd,minimum,cloexec):
        fd&=0xffffffff;minimum&=0xffffffff
        if fd>=8 or self.fds[fd][1]is None:return -9
        if minimum>=8:return -22
        obj=self.fds[fd][1]
        if self.ofds[obj][0]==U64:return -75
        free=[i for i in range(minimum,8)if self.fds[i][1]is None]
        if not free:return -24
        destination=free[0]
        if self.fds[destination][0]>=U64-1:return -75
        self.fds[destination]=[self.fds[destination][0]+1,obj,bool(cloexec)]
        self.ofds[obj][0]+=1;self.ofds[obj][5]+=1
        return destination


def layout(mask,shared):
    model=Model()
    for fd in range(8):
        if not mask&(1<<fd):continue
        obj=0 if shared else fd
        model.fds[fd]=[model.fds[fd][0],obj,bool(fd&1)]
        if model.ofds[obj][1]is None:model.ofds[obj]=[model.ofds[obj][0],obj%2,17+obj*19,1+obj%3,1024 if obj%2 else 0,0]
        model.ofds[obj][5]+=1
    return model
