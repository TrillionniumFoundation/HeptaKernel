#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Host integration fixture: native FD planner -> native positional RAM read."""
import ctypes as C
import errno
import json
import os
from pathlib import Path
import random
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve()
F = runpy.run_path(str(HERE.with_name("test_vfs_fd_route.py")))
Q, SLOT, ROUTE = F["Q"], F["SLOT"], F["REPLY"]
STATE = struct.Struct("<QQQ")
REQUEST = struct.Struct("<QQQQ")
REPLY = struct.Struct("<QQQQ")
CAPACITY = 128


def buf(raw):
    return C.create_string_buffer(raw,len(raw))


class Bridge:
    """Trusted fixture owns opaque bindings throughout each sequential call."""

    def __init__(self, route, pread, table, objects):
        self.route, self.pread = route, pread
        self.table, self.objects = table, objects
        self.pread_calls = 0

    def call(self, fd, cookie, offset, count):
        rq = buf(Q.pack(fd,cookie,0))
        table = buf(self.table)
        route = buf(b"R"*40)
        status = self.route(C.addressof(rq),len(rq),C.addressof(route),len(route),
                            C.addressof(table),len(table))
        assert not status and table.raw == self.table
        wire, error, obj, gen, mode = ROUTE.unpack(route)
        assert not wire
        if error:
            assert (obj,gen,mode) == (0,0,0)
            return error,b""
        binding = self.objects.get(obj)
        if binding is None:
            return -errno.EBADF,b""
        state, parent_generation = binding
        req = buf(REQUEST.pack(7,parent_generation,count,offset))
        rep = buf(b"R"*(REPLY.size+CAPACITY))
        self.pread_calls += 1
        rc = self.pread(C.addressof(req),len(req),C.addressof(rep),len(rep),
                        C.addressof(state),len(state))
        assert rc == 0
        valid, moved, cursor, data_generation = REPLY.unpack_from(rep)
        assert not valid and (cursor,data_generation) == (12,parent_generation)
        assert rep.raw[REPLY.size+moved:] == b"R"*(CAPACITY-moved)
        return 0,rep.raw[REPLY.size:REPLY.size+moved]


def run(compiler, out):
    assert F["sha"](compiler) == F["COMPILER_SHA"]
    out.mkdir()
    src = HERE.parents[1]/"src"
    route, robj, rtext = F["build"](compiler,src/"vfs_fd_route.hepta",out,"route")
    pread, pobj, ptext = F["build"](compiler,src/"vfs_ram_file_copy.hepta",out,"data")
    rng = random.Random(0xFDFD)
    presets = ((101,32,1,47),(102,87,3,111),(103,55,2,31))
    table = (b"".join(SLOT.pack(cookie,oid,mode,0) for oid,cookie,mode,_ in presets)
             + SLOT.pack(41,0,0,0) + SLOT.pack(75,200,1,0))
    originals = {}
    objects = {}
    fds = []
    redirected = denied = linux_reads = 0
    with tempfile.TemporaryDirectory() as tmp:
        try:
            for oid,cookie,mode,size in presets:
                data = rng.randbytes(size)
                raw = STATE.pack(1000+oid,size,12)+data+b"~"*(CAPACITY-size)
                originals[oid] = raw
                objects[oid] = buf(raw),1000+oid
                p = Path(tmp)/str(oid)
                p.write_bytes(data)
                fds.append(os.open(p,{1:os.O_RDONLY,2:os.O_WRONLY,3:os.O_RDWR}[mode]))
                os.lseek(fds[-1],7,os.SEEK_SET)
            bridge = Bridge(route,pread,table,objects)
            for _ in range(500):
                for index,(oid,cookie,mode,size) in enumerate(presets):
                    off = rng.choice((0,size,max(0,size-1),CAPACITY,2**31,rng.randrange(200)))
                    count = rng.choice((0,1,64,128,4096,rng.randrange(200)))
                    prev = bridge.pread_calls
                    verdict = bridge.call(index,cookie,off,count)
                    try:
                        want = os.pread(fds[index],count,off)
                        linux_reads += 1
                    except OSError as exc:
                        assert mode == 2 and exc.errno == errno.EBADF
                        assert verdict == (-errno.EBADF,b"") and bridge.pread_calls == prev
                        denied += 1
                    else:
                        assert verdict == (0,want) and bridge.pread_calls == prev+1
                        redirected += 1
                    assert os.lseek(fds[index],0,os.SEEK_CUR) == 7
                for index,cookie in ((0,31),(3,41),(4,75),(5,0),(2**64-1,0)):
                    prev = bridge.pread_calls
                    assert bridge.call(index,cookie,0,1) == (-errno.EBADF,b"")
                    assert bridge.pread_calls == prev
                    denied += 1
                assert all(state.raw == originals[oid] for oid,(state,_) in objects.items())
        finally:
            for fd in fds:
                os.close(fd)
    assert redirected == linux_reads == bridge.pread_calls == 1000 and denied == 3000
    report = {"native_pread_calls":redirected,"linux_pread_success_comparisons":linux_reads,
              "no_native_pread_on_denial":denied,"guest_syscall":False,"route_object":robj,
              "route_text":rtext,"data_object":pobj,"data_text":ptext}
    (out/"report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")


if __name__ == "__main__":
    if sys.flags.optimize:
        raise RuntimeError("run with assertions enabled")
    run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
