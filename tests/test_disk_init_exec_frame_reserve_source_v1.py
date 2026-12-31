#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Interpret the reservation and original PMM HIA over Python-owned bytes.

No subject compiler, generated ELF, physical address or guest is executed.
The closed interpreter rejects every unsupported instruction.
"""
from __future__ import annotations
import argparse
from dataclasses import dataclass, field
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('reserve_author', ROOT/'tools/author_disk_init_exec_frame_reserve_v1.py')
author = importlib.util.module_from_spec(spec)
spec.loader.exec_module(author)
U64 = (1 << 64) - 1
NEG = lambda n: (-n) & U64
TRACE, OUTPUT = [], None
WRITE_CLOCK = 0


def sha(raw): return hashlib.sha256(raw).hexdigest()
def words(*values): return struct.pack('<'+'Q'*len(values), *values)
def word(raw, at=0): return struct.unpack_from('<Q', raw, at)[0]
def put(raw, at, value): struct.pack_into('<Q', raw, at, value)


@dataclass
class Storage:
    data: bytearray
    name: str
    loans: dict = field(default_factory=dict)
    next_loan: int = 0
    reads: int = 0
    writes: list = field(default_factory=list)


@dataclass
class View:
    storage: Storage
    start: int
    size: int
    writable: bool
    loan: int | None = None
    ancestors: tuple = ()

    def check(self, at, count, write=False):
        assert 0 <= at <= self.size and 0 <= count <= self.size-at, 'view bounds'
        assert not write or self.writable, 'readonly buffer write'
        assert self.loan is None or self.loan in self.storage.loans
        lo, hi = self.start+at, self.start+at+count
        for ident, other in self.storage.loans.items():
            if ident == self.loan or ident in self.ancestors:
                continue
            overlaps = lo < other.start+other.size and other.start < hi
            assert not overlaps or (not write and not other.writable), 'active loan overlap'

    def read(self, at, count):
        self.check(at, count)
        self.storage.reads += count
        return bytes(self.storage.data[self.start+at:self.start+at+count])

    def write(self, at, raw):
        global WRITE_CLOCK
        self.check(at, len(raw), True)
        self.storage.data[self.start+at:self.start+at+len(raw)] = raw
        WRITE_CLOCK += 1
        self.storage.writes.append([self.start+at, len(raw), raw.hex(), WRITE_CLOCK])

    def borrow(self, at, count, writable):
        self.check(at, count, writable)
        self.storage.next_loan += 1
        ident = self.storage.next_loan
        parents = self.ancestors + (() if self.loan is None else (self.loan,))
        child = View(self.storage, self.start+at, count, writable, ident, parents)
        self.storage.loans[ident] = child
        return child

    def end(self):
        assert self.loan is not None
        assert all(self.loan not in v.ancestors for v in self.storage.loans.values())
        assert self.storage.loans.pop(self.loan) is self


def root(raw, name, writable):
    return View(Storage(bytearray(raw), name), 0, len(raw), writable)


def names(text): return [p.split(':')[0] for p in text.split(',') if p]


class SourceInterpreter:
    def __init__(self, source=None, fault=None):
        own = author.SOURCE.read_bytes() if source is None else source
        provider = (ROOT/'src/pmm_multi_arena.hepta').read_bytes()
        assert sha(provider) == author.PMM_SHA
        self.functions = {}
        for raw in (own, provider):
            for match in re.finditer(rb'^fn (\w+)\(([^)]*)\) -> \(([^)]*)\) effects\([^)]*\) entry\((\w+)\)\n([\s\S]*?)^end\n', raw, re.M):
                fn, args, result, entry, body = (x.decode() for x in match.groups())
                assert fn not in self.functions
                blocks, current = {}, None
                for line in body.splitlines():
                    if line.startswith('block '):
                        block = re.fullmatch(r'block (\w+)\(([^)]*)\)', line)
                        assert block and block[1] not in blocks
                        current = (names(block[2]), [])
                        blocks[block[1]] = current
                    else:
                        assert current is not None
                        text = line.strip()
                        ret = re.fullmatch(r'ret\((\w+)\)', text)
                        jump = re.fullmatch(r'jump (\w+)\(([^)]*)\)', text)
                        branch = re.fullmatch(r'branch (\w+) (\w+)\(([^)]*)\) (\w+)\(([^)]*)\)', text)
                        op = re.fullmatch(r'(?:(\w+):(\w+)|(_)) = ([\w.]+)\(([^)]*)\)(?: (\{.*\}))?', text)
                        assert ret or jump or branch or op, text
                        if ret: instruction = ('ret', ret[1])
                        elif jump: instruction = ('jump', jump[1], names(jump[2]))
                        elif branch: instruction = ('branch', branch[1], branch[2], names(branch[3]), branch[4], names(branch[5]))
                        else:
                            target, kind, unused, operation, operands, metadata = op.groups()
                            instruction = ('op', target, kind, unused, operation, names(operands), json.loads(metadata) if metadata else {})
                        current[1].append(instruction)
                self.functions[fn] = (names(args), result, entry, blocks)
        self.provider_calls = []
        self.instructions = 0
        self.fault = fault

    def run(self, name, args):
        if name == author.PROVIDER:
            return self.provider(args)
        parameters, result_type, label, blocks = self.functions[name]
        assert len(parameters) == len(args)
        values = args
        while True:
            params, body = blocks[label]
            assert len(params) == len(values)
            env = dict(zip(params, values, strict=True))
            for ins in body:
                self.instructions += 1
                assert self.instructions < 20000000, 'unbounded source execution'
                if ins[0] == 'ret': return env[ins[1]]
                if ins[0] == 'jump':
                    label, values = ins[1], [env[n] for n in ins[2]]
                    break
                if ins[0] == 'branch':
                    label, selected = (ins[2], ins[3]) if env[ins[1]] else (ins[4], ins[5])
                    values = [env[n] for n in selected]
                    break
                _, target, kind, unused, op, operands, meta = ins
                result = self.operation(op, [env[n] for n in operands], kind, meta)
                if not unused:
                    assert target not in env, 'duplicate SSA value'
                    if kind in ('u8','u32','u64','usize'):
                        assert type(result) is int and 0 <= result < 1 << {'u8':8,'u32':32,'u64':64,'usize':64}[kind]
                    elif kind == 'bool': assert type(result) is bool
                    env[target] = result
            else: raise AssertionError('missing terminator')

    def operation(self, op, a, kind, meta):
        if op == 'const': return meta['value']
        if op == 'call': return self.run(meta['function'], a)
        if op == 'buffer.len': return a[0].size
        if op == 'buffer.load': return a[0].read(a[1], 1)[0]
        if op == 'buffer.store': a[0].write(a[1], bytes([a[2]])); return None
        if op == 'buffer.fill_range': a[0].write(a[1], bytes([a[3]])*a[2]); return None
        if op in ('borrow.read_range','borrow.mut_range'):
            return a[0].borrow(a[1], a[2], op == 'borrow.mut_range')
        if op == 'borrow.read': return a[0].borrow(0, a[0].size, False)
        if op == 'loan.end': a[0].end(); return None
        if op.startswith('compare.'):
            x, y = a
            return {'eq':x==y,'ne':x!=y,'lt':x<y,'le':x<=y,'gt':x>y,'ge':x>=y}[op[8:]]
        if op == 'bool.and': return a[0] and a[1]
        if op == 'bool.or': return a[0] or a[1]
        if op == 'bool.not': return not a[0]
        if op == 'select': return a[1] if a[0] else a[2]
        if op == 'bit.and': return a[0] & a[1]
        if op == 'bit.or': return a[0] | a[1]
        if op == 'bit.xor': return a[0] ^ a[1]
        if op == 'int.cast':
            assert meta == {'mode':'wrap'}
            return a[0] & ((1 << {'u8':8,'u32':32,'u64':64,'usize':64}[kind])-1)
        if op == 'int.add.wrap': return (a[0]+a[1]) & U64
        if op == 'int.sub.wrap': return (a[0]-a[1]) & U64
        if op == 'int.mul.wrap': return (a[0]*a[1]) & U64
        if op == 'int.shl.checked':
            assert 0 <= a[1] < 64
            return (a[0] << a[1]) & U64
        if op == 'int.shr.checked':
            assert 0 <= a[1] < 64
            return a[0] >> a[1]
        raise AssertionError('unrecognized ordinary HIA operation '+op)

    def provider(self, args):
        request, reply, state = args
        call = len(self.provider_calls)+1
        before = state.read(0, state.size)
        req = request.read(0, request.size)
        operation = word(req)
        if self.fault == (call, 'refuse'):
            reply.write(0, words(5, 0, U64))
            result = 5
        else:
            result = self.run('pmm_multi_arena', args)
            if self.fault == (call, 'noop'):
                state.write(0, before)
            elif self.fault == (call, 'unrelated'):
                state.write(0, bytes([before[0]^1]))
            elif self.fault == (call, 'reply'):
                reply.write(16, words(31))
            elif self.fault == (call, 'status'):
                result = 256
        self.provider_calls.append(dict(index=call,operation=operation,request=req.hex(),
            status=result,reply=reply.read(0,reply.size).hex(),before_sha256=sha(before),
            after_sha256=sha(state.read(0,state.size))))
        return result


def fixture(rows=None, occupied=None, tail=0):
    """Independent set-based fixtures, without any firmware provenance claim."""
    if rows is None: rows = [(0xc01000, 24)]
    occupied = [set() for _ in rows] if occupied is None else [set(x) for x in occupied]
    n = len(rows)
    def encode(sets):
        bodies = []
        for (base, pages), used in zip(rows, sets, strict=True):
            assert all(0 <= p < pages for p in used)
            bitmap = bytearray((pages+7)//8)
            for p in used: bitmap[p//8] |= 1 << (p%8)
            bodies.append(words(3552580688320940353,pages,base,0,pages-len(used),0,0,0)+bitmap)
        offs = [32+8*n]
        for b in bodies: offs.append(offs[-1]+len(b))
        return words(int.from_bytes(b'HKMA0001','little'),1,n,*offs)+b''.join(bodies)
    pristine = encode([set() for _ in rows])
    current = encode(occupied)
    used, free = len(pristine), sum(p for _,p in rows)
    pool = bytearray(12288)
    pool[:128] = words(int.from_bytes(b'HKPMM001','little'),1,0xc01000,0x4000000,
                       used,n,free,1,0,1,4096,2,0,0,0,0)
    pool[128:192] = words(1,1,0xc01000,0x4000000,1,1,0,0)
    pool[4320:4352] = words(0,used,n,free)
    pool[4352:4384] = words(2,0,0,0)
    pool[4384:4408] = words(0,free,U64)
    pool[4416:4416+used] = pristine
    metadata = current+bytes([tail])*(4096-used)
    choices = [(i,p,base+p*4096) for i,((base,pages),taken) in enumerate(zip(rows,occupied,strict=True)) for p in range(pages) if p not in taken][:6]
    expected = [set(x) for x in occupied]
    for i,p,_ in choices: expected[i].add(p)
    after = encode(expected)+metadata[used:]
    return bytes(pool),metadata,after,choices


def invoke(export, pool, metadata, work, fault=None, source=None):
    global WRITE_CLOCK
    WRITE_CLOCK = 0
    vm = SourceInterpreter(source=source, fault=fault)
    p = root(pool, 'pool', False)
    m = root(metadata, 'metadata', export != author.EXPORTS[2])
    w = root(work, 'work', True)
    result = vm.run(export, [p,m,w])
    assert not p.storage.loans and not m.storage.loans and not w.storage.loans
    row = dict(export=export,status=result,instructions=vm.instructions,
               provider_calls=vm.provider_calls,root_reads=[x.storage.reads for x in (p,m,w)],
               root_write_counts=[len(x.storage.writes) for x in (p,m,w)],
               root_sha256=[sha(bytes(x.storage.data)) for x in (p,m,w)],fault=fault,
               subject_sha256=sha(author.SOURCE.read_bytes() if source is None else source),
               authoritative_writes=dict(metadata=m.storage.writes,
                 work=[x for x in w.storage.writes if x[0]<256 or x[0]>=author.BEFORE]))
    TRACE.append(row)
    if OUTPUT is not None:
        index = len(TRACE)-1
        path = OUTPUT/f'call-{index:04d}'
        path.mkdir()
        for name, raw in [('pool.before',pool),('metadata.before',metadata),('work.before',work),
                          ('pool.after',bytes(p.storage.data)),('metadata.after',bytes(m.storage.data)),
                          ('work.after',bytes(w.storage.data))]: (path/name).write_bytes(raw)
        (path/'trace.json').write_text(json.dumps(row,indent=2,sort_keys=True)+'\n')
        if source is not None: (path/'subject.hepta').write_bytes(source)
    return result,bytes(m.storage.data),bytes(w.storage.data),vm,(p,m,w)


def blank(): return bytes(256)+bytes([0xa5])*(author.WORK_BYTES-256)
def authoritative(work): return work[:256]+work[author.BEFORE:author.BEFORE+4096]+work[author.AFTER:author.AFTER+4096]



def reachable_blocks(source):
    results = {}
    for match in re.finditer(rb'^fn ([A-Za-z0-9_]+)\([^\n]* entry\(([A-Za-z0-9_]+)\)\n([\s\S]*?)^end\n', source, re.M):
        name, entry, body = match.groups()
        blocks = {m.group(1): m.group(0) for m in re.finditer(
            rb'^block ([A-Za-z0-9_]+)\([^\n]*\)\n[\s\S]*?(?=^block |\Z)', body, re.M)}
        reached, pending = set(), [entry]
        while pending:
            label = pending.pop()
            if label in reached:
                continue
            assert label in blocks, (name.decode(), 'unknown target', label.decode())
            reached.add(label)
            for line in blocks[label].splitlines():
                if line.strip().startswith((b'branch ', b'jump ')):
                    pending.extend(re.findall(rb'([A-Za-z0-9_]+)\(', line))
        missing = sorted(set(blocks)-reached)
        assert not missing, (name.decode(), 'unreachable blocks', [x.decode() for x in missing])
        results[name.decode()] = len(reached)
    assert results, 'no HIA functions'
    return results

class ReservationTests(unittest.TestCase):
    def test_author_and_exact_helper_inverse(self):
        generated, inverse = author.generate()
        self.assertEqual(generated,author.SOURCE.read_bytes())
        self.assertEqual(len(inverse),14)
        self.assertEqual(json.loads(author.ABI.read_bytes()),author.contract(generated,inverse))
        graph = reachable_blocks(generated)
        self.assertEqual(len(graph),20)
        original = author.function(generated,author.EXPORTS[0])
        changed = original[:-4]+b'block unreachable_error()\n  dead_result:u64 = const() {"value":0}\n  ret(dead_result)\nend\n'
        control = generated.replace(original,changed,1)
        with self.assertRaisesRegex(AssertionError,'unreachable blocks'):
            reachable_blocks(control)
        if OUTPUT is not None:
            (OUTPUT/'unreachable-control.hepta').write_bytes(control)
            (OUTPUT/'cfg-reachability.json').write_text(json.dumps(dict(
                status='PASS',subject_sha256=sha(generated),functions=graph,
                rejected_control_sha256=sha(control)),indent=2,sort_keys=True)+'\n')
        vm=SourceInterpreter()
        for _,_,_,blocks in vm.functions.values():
            for _,body in blocks.values():
                for ins in body:
                    if ins[0]=='op' and ins[4]=='call':
                        self.assertIn(ins[6]['function'],set(vm.functions)|{author.PROVIDER})

    def test_actual_source_allocation_and_abort(self):
        cases=[fixture(occupied=[range(6)]),
               fixture(rows=[(0xc01000+0x3000*i,1) for i in range(6)]),
               fixture(rows=[(0x3ffa000,6)]),
               fixture(rows=[(0xc01000,3),(0xc10000,9)],occupied=[{0},{0,2}],tail=0x6c)]
        for pool,meta,expected,choices in cases:
            with self.subTest(layout=choices):
                status,after,work,vm,_=invoke(author.EXPORTS[0],pool,meta,blank())
                self.assertEqual(status,0); self.assertEqual(after,expected)
                self.assertEqual([r['operation'] for r in vm.provider_calls],[2]+[0]*6+[2])
                self.assertEqual(work[128:176],words(*(x[2] for x in choices)))
                self.assertEqual(work[176:224],words(*(x[0] for x in choices)))
                self.assertEqual(work[author.BEFORE:author.BEFORE+4096],meta)
                self.assertEqual(work[author.AFTER:author.AFTER+4096],after)
                self.assertEqual(word(work,96),1)
                status,restored,aborted,vm,_=invoke(author.EXPORTS[1],pool,after,work)
                self.assertEqual(status,0); self.assertEqual(restored,meta)
                self.assertEqual(aborted[:256],bytes(256))
                self.assertEqual([r['operation'] for r in vm.provider_calls],[2]+[0]*6+[2])
                self.assertEqual(aborted[author.BEFORE:author.BEFORE+4096],meta)
                self.assertEqual(aborted[author.AFTER:author.AFTER+4096],after)

    def test_invalid_extents_zero_payload_access(self):
        pool,meta,_,_=fixture()
        original=[pool,meta,blank()]
        for export in author.EXPORTS:
            for root_index in range(3):
                for delta in (-1,1):
                    args=list(original)
                    args[root_index]=args[root_index][:-1] if delta<0 else args[root_index]+b'\0'
                    status,_,_,vm,roots=invoke(export,*args)
                    self.assertEqual(status,NEG(22));self.assertEqual(len(vm.provider_calls),0)
                    for v,b in zip(roots,args,strict=True):
                        self.assertEqual(bytes(v.storage.data),b)
                        self.assertEqual(v.storage.reads,0);self.assertFalse(v.storage.writes)

    def test_partial_allocation_and_provider_corruption_preserve_official(self):
        pool,meta,_,_=fixture(occupied=[range(6)])
        for call in range(2,8):
            status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank(),fault=(call,'refuse'))
            self.assertEqual(status,NEG(12)); self.assertEqual(after,meta); self.assertEqual(work[:256],bytes(256))
        for call,kind in [(2,'noop'),(4,'unrelated'),(7,'reply'),(3,'status'),(1,'unrelated'),(8,'unrelated')]:
            status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank(),fault=(call,kind))
            self.assertEqual(status,NEG(5)); self.assertEqual(after,meta); self.assertEqual(work[:256],bytes(256))

    def test_live_allocator_geometry_and_exhaustion(self):
        pool,meta,_,_=fixture(rows=[(0xc01000,8)],occupied=[range(3)])
        status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank())
        self.assertEqual(status,NEG(12));self.assertEqual(after,meta);self.assertEqual(work[:256],bytes(256))
        pool,meta,_,_=fixture()
        wrong=bytearray(meta);put(wrong,40+16,0xd01000)
        status,after,work,_,_=invoke(author.EXPORTS[0],pool,bytes(wrong),blank())
        self.assertEqual(status,NEG(5));self.assertEqual(after,wrong);self.assertEqual(work[:256],bytes(256))

    def test_abort_conflict_and_lease_corruption_keep_ownership(self):
        pool,meta,_,_=fixture(occupied=[range(6)])
        status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank())
        self.assertEqual(status,0)
        stale=bytearray(after);stale[-1]^=1
        status,observed,retained,vm,_=invoke(author.EXPORTS[1],pool,bytes(stale),work)
        self.assertEqual(status,NEG(16));self.assertEqual(observed,stale);self.assertEqual(retained,work)
        self.assertFalse(vm.provider_calls)
        for at in (8,48,56,104,128,176,224,author.BEFORE+64,author.AFTER+64):
            altered=bytearray(work);altered[at]^=1
            status,observed,retained,_,_=invoke(author.EXPORTS[1],pool,after,bytes(altered))
            self.assertIn(status,(NEG(5),NEG(16)));self.assertEqual(observed,after)
            self.assertEqual(authoritative(retained),authoritative(altered))
        for call,kind in [(1,'refuse'),(4,'refuse'),(2,'noop'),(8,'unrelated')]:
            status,observed,retained,_,_=invoke(author.EXPORTS[1],pool,after,work,fault=(call,kind))
            self.assertEqual(status,NEG(5));self.assertEqual(observed,after)
            self.assertEqual(authoritative(retained),authoritative(work))

    def test_handoff_blocks_all_reserve_layer_release(self):
        pool,meta,_,_=fixture(occupied=[range(6)])
        status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank())
        self.assertEqual(status,0)
        status,observed,handed,vm,roots=invoke(author.EXPORTS[2],pool,after,work)
        self.assertEqual(status,0);self.assertEqual(observed,after)
        expected=bytearray(work);put(expected,96,2)
        self.assertEqual(authoritative(handed),authoritative(expected))
        self.assertFalse(roots[1].storage.writes)
        for export in author.EXPORTS:
            status,observed,retained,vm,_=invoke(export,pool,after,handed)
            self.assertEqual(status,NEG(16));self.assertEqual(observed,after);self.assertEqual(retained,handed)
            self.assertFalse(vm.provider_calls)

    def test_reuse_after_abort_and_publication_order(self):
        pool,meta,_,_=fixture(occupied=[range(6)])
        status,after,work,_,roots=invoke(author.EXPORTS[0],pool,meta,blank())
        self.assertEqual(status,0)
        self.assertEqual([x[0] for x in roots[2].storage.writes[-8:]],list(range(8)))
        self.assertLess(roots[1].storage.writes[-1][3],roots[2].storage.writes[-8][3])
        status,restored,empty,_,roots=invoke(author.EXPORTS[1],pool,after,work)
        self.assertEqual(status,0);self.assertEqual(restored,meta)
        public=[x for x in roots[2].storage.writes if x[0]<256]
        self.assertEqual([x[0] for x in public[:8]],list(range(8)))
        self.assertLess(public[7][3],roots[1].storage.writes[0][3])
        status,again,new,_,_=invoke(author.EXPORTS[0],pool,restored,empty)
        self.assertEqual(status,0);self.assertEqual(again,after);self.assertEqual(new[:256],work[:256])

    def test_source_controls_detect_geometry_phase_and_order_weakening(self):
        source=author.SOURCE.read_bytes()
        pool,meta,_,_=fixture(occupied=[range(6)])
        status,after,work,_,_=invoke(author.EXPORTS[0],pool,meta,blank())
        self.assertEqual(status,0)
        # A return-zero handoff which leaves phase1 permits an illicit abort.
        handoff=author.function(source,author.EXPORTS[2])
        self.assertEqual(handoff.count(b'{"value":2}'),1)
        altered=source.replace(handoff,handoff.replace(b'{"value":2}',b'{"value":1}'),1)
        status,observed,handed,_,_=invoke(author.EXPORTS[2],pool,after,work,source=altered)
        self.assertEqual(status,0);self.assertEqual(word(handed,96),1)
        status,restored,_,_,_=invoke(author.EXPORTS[1],pool,observed,handed)
        self.assertEqual(status,0);self.assertEqual(restored,meta)
        # A self-consistent PMM for a different arena must fail pool binding.
        geometry=author.function(source,'xr_geometry')
        fake=(b'fn xr_geometry(pool:readbuf,metadata:readbuf) -> (bool) effects(read,trap) entry(start)\n'
              b'block start(pool:readbuf,metadata:readbuf)\n'
              b'  accepted:bool = const() {"value":true}\n  ret(accepted)\nend\n')
        altered=source.replace(geometry,fake,1)
        changed=bytearray(meta);put(changed,40+16,0xd01000)
        status,_,_,_,_=invoke(author.EXPORTS[0],pool,bytes(changed),blank(),source=altered)
        self.assertEqual(status,0)
        # Identical final bytes do not excuse READY before the official copy.
        reserve=author.function(source,author.EXPORTS[0])
        publish=reserve.split(b'block publish(',1)[1].split(b'block invalid()',1)[0]
        lines=publish.splitlines(keepends=True)
        ready=next(i for i,line in enumerate(lines) if ('{"value":'+str(author.MAGIC)+'}').encode() in line)
        moved=lines[ready:ready+3]
        self.assertIn(b'"function":"xr_write"',moved[-1])
        del lines[ready:ready+3]
        lines[1:1]=moved
        bad_reserve=reserve.replace(publish,b''.join(lines),1)
        altered=source.replace(reserve,bad_reserve,1)
        status,wrong_after,wrong_work,_,roots=invoke(author.EXPORTS[0],pool,meta,blank(),source=altered)
        self.assertEqual(status,0);self.assertEqual(wrong_after,after);self.assertEqual(wrong_work,work)
        ready_events=[x for x in roots[2].storage.writes if x[0]<8]
        self.assertLess(ready_events[-1][3],roots[1].storage.writes[0][3])


def main():
    global OUTPUT
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--test')
    args=parser.parse_args()
    OUTPUT=args.output.resolve();OUTPUT.mkdir(parents=True,exist_ok=False)
    tests=unittest.defaultTestLoader.loadTestsFromTestCase(ReservationTests)
    if args.test: tests=unittest.TestSuite([ReservationTests(args.test)])
    result=unittest.TextTestRunner(verbosity=2).run(tests)
    report=dict(schema='heptakernel.disk-init-exec-frame-reserve-source.v1',
                status='PASS' if result.wasSuccessful() else 'FAIL',groups=result.testsRun,
                cases=len(TRACE),source=sha(author.SOURCE.read_bytes()),provider_source=author.PMM_SHA,
                interpreted_provider_calls=sum(len(r['provider_calls']) for r in TRACE),
                new_native_subject_executions=0,new_guest_executions=0,
                tests=TRACE,failures=[dict(test=str(t),traceback=s) for t,s in result.failures+result.errors])
    (OUTPUT/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('tests','failures')}))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__=='__main__': main()
