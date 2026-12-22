#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the canonical descriptor owner to the original HIA directory reader."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from author_ext2_dir_emit_batch import HIA
OWNER_SHA = 'b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8'
OWNER_OFFSET, OWNER_BYTES, CONTEXT_BYTES = 64, 8992, 1312896
CONTEXT_OFFSET = OWNER_OFFSET + OWNER_BYTES
STATE_BYTES = CONTEXT_OFFSET + CONTEXT_BYTES
EXPORT = 'native_vfs_directory_ofd'


class Source(HIA):
    def read(self, root, at):
        if isinstance(at, int): at = self.const(at)
        return self.call('vdo_state_at', [root, at])
    def write(self, root, at, value):
        if isinstance(at, int): at = self.const(at)
        return self.call('vdo_put', [root, at, value], 'u32')


def entry():
    h = Source()
    h.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    h.line('exports(' + EXPORT + ')')
    h.line('import native_ext2_dir_emit_batch(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    image, state, output = h.function(EXPORT, 'image:readbuf,state:mutbuf,output:mutbuf', 'read,write,trap')
    good = h.calc('compare.eq', [h.calc('buffer.len', [state], 'usize'), h.const(STATE_BYTES, 'usize')], 'bool')
    h.branch(good, 'owner', [image, state, output], 'invalid', [])
    image, state, output = h.block('owner', 'image:readbuf,state:mutbuf,output:mutbuf')
    owner = h.loan(state, OWNER_OFFSET, OWNER_BYTES, True)
    valid = h.call('vdo_state_valid', [owner], 'bool'); h.endloan(owner)
    h.branch(valid, 'descriptor', [image, state, output], 'malformed', [])
    image, state, output = h.block('descriptor', 'image:readbuf,state:mutbuf,output:mutbuf')
    fd = h.calc('bit.and', [h.read(state, 0), h.const(0xffffffff)])
    good = h.calc('compare.lt', [fd, h.const(8)], 'bool')
    h.branch(good, 'opened', [image, state, output, fd], 'badfd', [])
    image, state, output, fd = h.block('opened', 'image:readbuf,state:mutbuf,output:mutbuf,fd:u64')
    offset = h.calc('int.add.wrap', [h.calc('int.mul.wrap', [fd, h.const(32)]), h.const(OWNER_OFFSET + 8)])
    obj = h.read(state, offset)
    live = h.calc('compare.ne', [obj, h.const(0)], 'bool')
    h.branch(live, 'description', [image, state, output, obj], 'badfd', [])
    image, state, output, obj = h.block('description', 'image:readbuf,state:mutbuf,output:mutbuf,object:u64')
    base = h.calc('int.add.wrap', [h.call('vdo_ofd_base', [obj]), h.const(OWNER_OFFSET)])
    inode = h.read(state, h.calc('int.add.wrap', [base, h.const(8)]))
    access = h.read(state, h.calc('int.add.wrap', [base, h.const(24)]))
    readable = h.calc('compare.ne', [h.calc('bit.and', [access, h.const(1)]), h.const(0)], 'bool')
    h.branch(readable, 'directory', [image, state, output, base, inode], 'badfd', [])
    image, state, output, base, inode = h.block('directory', 'image:readbuf,state:mutbuf,output:mutbuf,base:u64,inode:u64')
    at = h.calc('int.add.wrap', [h.const(16), h.calc('int.mul.wrap', [h.calc('int.sub.wrap', [inode, h.const(1)]), h.const(8)])])
    disk_inode = h.read(state, at)
    is_directory = h.calc('compare.ne', [disk_inode, h.const(0)], 'bool')
    h.branch(is_directory, 'capacity', [image, state, output, base, disk_inode], 'notdir', [])
    image, state, output, base, disk_inode = h.block('capacity', 'image:readbuf,state:mutbuf,output:mutbuf,base:u64,disk_inode:u64')
    capacity = h.calc('bit.and', [h.read(state, 8), h.const(0xffffffff)])
    fits = h.calc('compare.le', [capacity, h.cast(h.calc('buffer.len', [output], 'usize'), 'u64')], 'bool')
    bounded = h.calc('compare.le', [capacity, h.const(0x7fffffff)], 'bool')
    good = h.calc('bool.and', [fits, bounded], 'bool')
    h.branch(good, 'generation', [image, state, output, base, disk_inode, capacity], 'invalid', [])
    image, state, output, base, disk_inode, capacity = h.block('generation', 'image:readbuf,state:mutbuf,output:mutbuf,base:u64,disk_inode:u64,capacity:u64')
    generation = h.read(state, base)
    room = h.calc('compare.lt', [generation, h.const(0xffffffffffffffff)], 'bool')
    h.branch(room, 'query', [image, state, output, base, disk_inode, capacity, generation], 'exhausted', [])
    image, state, output, base, disk_inode, capacity, generation = h.block('query', 'image:readbuf,state:mutbuf,output:mutbuf,base:u64,disk_inode:u64,capacity:u64,generation:u64')
    cursor = h.read(state, h.calc('int.add.wrap', [base, h.const(16)]))
    h.write(state, CONTEXT_OFFSET, disk_inode)
    h.write(state, CONTEXT_OFFSET + 8, cursor)
    h.write(state, CONTEXT_OFFSET + 16, capacity)
    context = h.loan(state, CONTEXT_OFFSET, CONTEXT_BYTES, True)
    returned = h.call('native_ext2_dir_emit_batch', [image, context, output]); h.endloan(context)
    next_cursor = h.read(state, CONTEXT_OFFSET + 8)
    changed = h.calc('compare.ne', [cursor, next_cursor], 'bool')
    h.branch(changed, 'publish', [state, base, generation, next_cursor, returned], 'returned', [returned])
    state, base, generation, cursor, returned = h.block('publish', 'state:mutbuf,base:u64,generation:u64,cursor:u64,returned:u64')
    h.write(state, base, h.calc('int.add.wrap', [generation, h.const(1)]))
    h.write(state, h.calc('int.add.wrap', [base, h.const(16)]), cursor)
    h.jump('returned', [returned])
    returned, = h.block('returned', 'result:u64'); h.ret(returned)
    for name, errno in [('invalid', 22), ('badfd', 9), ('notdir', 20), ('malformed', 5), ('exhausted', 75)]:
        h.line('block ' + name + '()'); h.ret(h.const((-errno) & 0xffffffffffffffff))
    h.end()
    return '\n'.join(h.lines) + '\n'


def author():
    raw = (ROOT / 'src/vfs_open_owner.hepta').read_bytes()
    assert hashlib.sha256(raw).hexdigest() == OWNER_SHA
    bodies = {name: body for body, name in re.findall(r'^(fn ([A-Za-z_0-9]+)\(.*?^end\n)', raw.decode(), re.M | re.S)}
    wanted = {'state_valid', 'state_at', 'put'}
    while True:
        dependencies = {name for body in wanted for name in re.findall(r'"function":"([A-Za-z_0-9]+)"', bodies[body])}
        if dependencies <= wanted: break
        wanted |= dependencies
    output, retained = entry(), []
    for name, body in bodies.items():
        if name not in wanted: continue
        renamed = body
        for function in wanted:
            renamed = renamed.replace('fn ' + function + '(', 'fn vdo_' + function + '(')
            renamed = renamed.replace('"function":"' + function + '"', '"function":"vdo_' + function + '"')
        output += renamed
        retained.append(dict(function=name, bytes=len(body.encode()), sha256=hashlib.sha256(body.encode()).hexdigest()))
    return output.encode(), dict(owner_source_sha256=OWNER_SHA, unchanged_owner_helpers=retained,
        provider_source_modified=False, state_bytes=STATE_BYTES, owner_offset=OWNER_OFFSET,
        context_offset=CONTEXT_OFFSET, export=EXPORT)


def main():
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--write', action='store_true')
    args = parser.parse_args(); source, record = author(); path = ROOT / 'src/vfs_directory_ofd.hepta'
    if args.write: path.write_bytes(source)
    else: assert path.read_bytes() == source
    print(json.dumps(dict(record, source_sha256=hashlib.sha256(source).hexdigest()), sort_keys=True))
if __name__ == '__main__': main()
