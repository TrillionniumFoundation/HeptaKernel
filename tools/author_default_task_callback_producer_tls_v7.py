#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary callback production and direct, unchanged V6 completion."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/default_task_callback_producer_tls_v7.hepta'
ABI = ROOT / 'compatibility/default-task-callback-producer-tls-v7-abi.json'
PRODUCE = 'native_default_task_callback_produce_tls_v7'
COMPLETE = 'native_default_task_callback_complete_tls_v7'
PROVIDER = 'native_default_task_callback_route_tls_v6'
EXPORTS = (PRODUCE, COMPLETE)
MASK = (1 << 64) - 1
UNCALLED = -115 & MASK
INPUT_MAGIC = int.from_bytes(b'CBPROD07', 'little')
RECEIPT_MAGIC = int.from_bytes(b'DTCBRC06', 'little')
TRANSPORT_MAGIC = int.from_bytes(b'UCNBTR01', 'little')


class Text:
    def __init__(self): self.lines, self.serial = [], 0
    def line(self, value): self.lines.append(value)
    def value(self, kind, expression):
        self.serial += 1
        name = 'v7_' + str(self.serial)
        self.line(f'  {name}:{kind} = {expression}')
        return name
    def c(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def op(self, kind, name, *args): return self.value(kind, name + '(' + ','.join(args) + ')')
    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') {"function":"' + name + '"}')
    def read(self, root, at):
        return self.call('u64', 'cp7_read', root, self.c(at, 'usize') if isinstance(at, int) else at)
    def write(self, root, at, value):
        return self.call('u32', 'cp7_write', root, self.c(at, 'usize') if isinstance(at, int) else at, value)
    def same(self, a, b): return self.op('bool', 'compare.eq', a, b)
    def eq(self, value, number): return self.same(value, self.c(number))
    def all(self, *values):
        result = values[0]
        for value in values[1:]: result = self.op('bool', 'bool.and', result, value)
        return result
    def either(self, a, b): return self.op('bool', 'bool.or', a, b)
    def fn(self, name, args, result='u64', effects='read,trap'):
        self.line(f'fn {name}({args}) -> ({result}) effects({effects}) entry(start)')
        self.line(f'block start({args})')
    def ret(self, value): self.line('  ret(' + value + ')')
    def result(self, label, number):
        self.line('block ' + label + '()'); self.ret(self.c(number & MASK))
    def shape(self, rows, destination):
        checks = [self.same(self.op('usize', 'buffer.len', root), self.c(size, 'usize')) for root, size in rows]
        self.line('  branch ' + self.all(*checks) + ' ' + destination + ' invalid()')
    def view(self, root, at, size, mutable=False):
        return self.op('mutbuf' if mutable else 'readbuf', 'borrow.mut_range' if mutable else 'borrow.read_range',
                       root, self.c(at, 'usize'), self.c(size, 'usize'))
    def end(self, *views):
        for view in views: self.line('  _ = loan.end(' + view + ')')


def helpers(t):
    t.fn('cp7_read', 'r:readbuf,at:usize')
    t.line('  jump loop(r,at,' + t.c(0, 'usize') + ',' + t.c(0) + ')')
    t.line('block loop(lr:readbuf,la:usize,li:usize,acc:u64)')
    more = t.op('bool', 'compare.lt', 'li', t.c(8, 'usize'))
    t.line('  branch ' + more + ' byte(lr,la,li,acc) done(acc)')
    t.line('block byte(br:readbuf,ba:usize,bi:usize,bacc:u64)')
    byte = t.op('u8', 'buffer.load', 'br', t.op('usize', 'int.add.wrap', 'ba', 'bi'))
    word = t.value('u64', 'int.cast(' + byte + ') {"mode":"wrap"}')
    index = t.value('u64', 'int.cast(bi) {"mode":"wrap"}')
    shifted = t.op('u64', 'int.shl.checked', word, t.op('u64', 'int.mul.wrap', index, t.c(8)))
    after = t.op('u64', 'bit.or', 'bacc', shifted)
    following = t.op('usize', 'int.add.wrap', 'bi', t.c(1, 'usize'))
    t.line('  jump loop(br,ba,' + following + ',' + after + ')')
    t.line('block done(answer:u64)'); t.ret('answer'); t.line('end')
    t.fn('cp7_write', 'r:mutbuf,at:usize,value:u64', result='u32', effects='write,trap')
    t.line('  jump loop(r,at,value,' + t.c(0, 'usize') + ')')
    t.line('block loop(lr:mutbuf,la:usize,lv:u64,li:usize)')
    more = t.op('bool', 'compare.lt', 'li', t.c(8, 'usize'))
    t.line('  branch ' + more + ' byte(lr,la,lv,li) done()')
    t.line('block byte(br:mutbuf,ba:usize,bv:u64,bi:usize)')
    index = t.value('u64', 'int.cast(bi) {"mode":"wrap"}')
    word = t.op('u64', 'int.shr.checked', 'bv', t.op('u64', 'int.mul.wrap', index, t.c(8)))
    byte = t.value('u8', 'int.cast(' + word + ') {"mode":"wrap"}')
    at = t.op('usize', 'int.add.wrap', 'ba', 'bi')
    t.line('  _ = buffer.store(br,' + at + ',' + byte + ')')
    following = t.op('usize', 'int.add.wrap', 'bi', t.c(1, 'usize'))
    t.line('  jump loop(br,ba,bv,' + following + ')')
    t.line('block done()'); t.ret(t.c(0, 'u32')); t.line('end')
    t.fn('cp7_captured_word', 'a:readbuf,at:usize')
    first = t.eq(t.read('a', 24), 0)
    base = t.op('usize', 'select', first, t.c(320, 'usize'), t.c(480, 'usize'))
    t.ret(t.read('a', t.op('usize', 'int.add.wrap', base, 'at'))); t.line('end')
    t.fn('cp7_captured_set', 'a:readbuf', result='bool')
    nr = t.call('u64', 'cp7_captured_word', 'a', t.c(112, 'usize'))
    option = t.call('u64', 'cp7_captured_word', 'a', t.c(72, 'usize'))
    low_nr = t.op('u64', 'bit.and', nr, t.c(0xffffffff))
    low_option = t.op('u64', 'bit.and', option, t.c(0xffffffff))
    t.ret(t.all(t.eq(low_nr, 158), t.either(t.eq(low_option, 4097), t.eq(low_option, 4098)))); t.line('end')
    t.fn('cp7_frame_equal', 'input:readbuf,authority:readbuf', result='bool')
    t.line('  jump loop(input,authority,' + t.c(0, 'usize') + ')')
    t.line('block loop(li:readbuf,la:readbuf,at:usize)')
    more = t.op('bool', 'compare.lt', 'at', t.c(160, 'usize'))
    t.line('  branch ' + more + ' check(li,la,at) yes()')
    t.line('block check(ci:readbuf,ca:readbuf,cat:usize)')
    skip = t.all(t.eq(t.read('ca', 56), 8), t.same('cat', t.c(112, 'usize')))
    t.line('  branch ' + skip + ' next(ci,ca,cat) compare(ci,ca,cat)')
    t.line('block compare(pi:readbuf,pa:readbuf,pat:usize)')
    incoming = t.read('pi', t.op('usize', 'int.add.wrap', t.c(64, 'usize'), 'pat'))
    captured = t.call('u64', 'cp7_captured_word', 'pa', 'pat')
    t.line('  branch ' + t.same(incoming, captured) + ' next(pi,pa,pat) no()')
    t.line('block next(ni:readbuf,na:readbuf,nat:usize)')
    following = t.op('usize', 'int.add.wrap', 'nat', t.c(8, 'usize'))
    t.line('  jump loop(ni,na,' + following + ')')
    t.line('block yes()'); t.ret(t.c(True, 'bool'))
    t.line('block no()'); t.ret(t.c(False, 'bool')); t.line('end')


def producer(t):
    t.fn(PRODUCE, 'input:readbuf,authority:readbuf,receipt:mutbuf', effects='read,write,trap')
    t.shape((('input', 320), ('authority', 1408), ('receipt', 256)), 'binding(input,authority,receipt)')
    t.line('block binding(bi:readbuf,ba:readbuf,br:mutbuf)')
    serial, slot, phase = (t.read('ba', at) for at in (16, 24, 56))
    checks = [t.eq(t.read('bi', 0), INPUT_MAGIC), t.eq(t.read('bi', 8), 7),
              t.op('bool', 'compare.gt', serial, t.c(0)), t.op('bool', 'compare.lt', slot, t.c(2)),
              t.same(t.read('bi', 24), serial), t.same(t.read('bi', 32), slot),
              t.eq(t.read('bi', 48), 0), t.eq(t.read('bi', 56), 0),
              t.either(t.eq(phase, 3), t.eq(phase, 8))]
    t.line('  branch ' + t.all(*checks) + ' tls(bi,ba,br) stale()')
    t.line('block tls(ti:readbuf,ta:readbuf,tr:mutbuf)')
    status = t.read('ti', 16)
    canonical = t.either(t.eq(status, 0), t.eq(status, 1))
    t.line('  branch ' + canonical + ' route(ti,ta,tr,' + status + ') refused(' + status + ')')
    t.line('block route(ri:readbuf,ra:readbuf,rr:mutbuf,rs:u64)')
    selected = t.call('bool', 'cp7_captured_set', 'ra')
    t.line('  branch ' + selected + ' handled(ri,ra,rr,rs) delegated(ri,ra,rr,rs)')
    t.line('block handled(hi:readbuf,ha:readbuf,hr:mutbuf,hs:u64)')
    valid = t.all(t.eq('hs', 0), t.eq(t.read('ha', 56), 8), t.eq(t.read('hi', 40), UNCALLED))
    sent, zero, tag = t.c(UNCALLED), t.c(0), t.c(2)
    t.line('  branch ' + valid + f' frame(hi,ha,hr,{sent},{zero},{tag}) protocol()')
    t.line('block delegated(di:readbuf,da:readbuf,dr:mutbuf,ds:u64)')
    t.line('  branch ' + t.eq('ds', 1) + ' transport(di,da,dr) protocol()')
    t.line('block transport(oi:readbuf,oa:readbuf,orr:mutbuf)')
    nr = t.call('u64', 'cp7_captured_word', 'oa', t.c(112, 'usize'))
    valid = t.all(t.eq(t.read('oi', 256), TRANSPORT_MAGIC), t.eq(t.read('oi', 264), 1),
                  t.same(t.read('oi', 280), nr), t.same(t.read('oi', 40), t.read('oi', 312)))
    t.line('  branch ' + valid + ' stage(oi,oa,orr) protocol()')
    t.line('block stage(si:readbuf,sa:readbuf,sr:mutbuf)')
    stage = t.read('si', 272)
    t.line('  branch ' + t.eq(stage, 1) + ' begin_refusal(si) completed_stage(si,sa,sr,' + stage + ')')
    t.line('block begin_refusal(fi:readbuf)')
    begin = t.read('fi', 288)
    checks = [t.op('bool', 'compare.ne', begin, t.c(0)), t.eq(t.read('fi', 296), UNCALLED),
              t.eq(t.read('fi', 304), UNCALLED), t.same(begin, t.read('fi', 312))]
    t.line('  branch ' + t.all(*checks) + ' refused(' + begin + ') protocol()')
    t.line('block completed_stage(ci:readbuf,ca:readbuf,cr:mutbuf,cs:u64)')
    checks = [t.eq('cs', 3), t.eq(t.read('ci', 288), 0),
              t.op('bool', 'compare.le', t.read('ci', 296), t.c(0xffffffff)),
              t.same(t.read('ci', 304), t.read('ci', 312))]
    t.line('  branch ' + t.all(*checks) + ' end_check(ci,ca,cr) protocol()')
    t.line('block end_check(ei:readbuf,ea:readbuf,er:mutbuf)')
    bridge, end = t.read('ei', 296), t.read('ei', 304)
    t.line('  branch ' + t.same(bridge, end) + ' phase_check(ei,ea,er,' + bridge + ') end_mismatch(' + end + ')')
    t.line('block end_mismatch(em:u64)')
    t.line('  branch ' + t.eq('em', 0) + ' protocol() refused(em)')
    t.line('block phase_check(pi:readbuf,pa:readbuf,pr:mutbuf,pb:u64)')
    normal = t.eq(t.read('pa', 56), 8)
    expected = t.op('u64', 'select', normal, t.c(0), t.c(16))
    one, tag = t.c(1), t.c(1)
    t.line('  branch ' + t.same('pb', expected) + f' frame(pi,pa,pr,pb,{one},{tag}) bridge_mismatch(pb)')
    t.line('block bridge_mismatch(bm:u64)')
    t.line('  branch ' + t.eq('bm', 0) + ' protocol() refused(bm)')
    t.line('block frame(vi:readbuf,va:readbuf,vr:mutbuf,vbridge:u64,vtls:u64,vroute:u64)')
    same = t.call('bool', 'cp7_frame_equal', 'vi', 'va')
    t.line('  branch ' + same + ' publish(vi,va,vr,vbridge,vtls,vroute) stale()')
    t.line('block publish(ui:readbuf,ua:readbuf,ur:mutbuf,ub:u64,ut:u64,utag:u64)')
    for at, value in ((8, t.c(6)), (16, t.read('ua', 16)), (24, t.read('ua', 24)),
                      (32, 'ub'), (40, 'ut'), (48, 'ub'), (56, 'utag')): t.write('ur', at, value)
    t.line('  jump copy(ui,ur,' + t.c(64, 'usize') + ')')
    t.line('block copy(yi:readbuf,yr:mutbuf,yat:usize)')
    more = t.op('bool', 'compare.lt', 'yat', t.c(256, 'usize'))
    t.line('  branch ' + more + ' word(yi,yr,yat) magic(yr)')
    t.line('block word(wi:readbuf,wr:mutbuf,wat:usize)')
    t.write('wr', 'wat', t.read('wi', 'wat'))
    following = t.op('usize', 'int.add.wrap', 'wat', t.c(8, 'usize'))
    t.line('  jump copy(wi,wr,' + following + ')')
    t.line('block magic(mr:mutbuf)')
    t.write('mr', 0, t.c(RECEIPT_MAGIC)); t.ret(t.c(0))
    t.line('block refused(error:u64)'); t.ret('error')
    t.result('invalid', -22); t.result('stale', -5); t.result('protocol', -71); t.line('end')


def completion(t):
    t.fn(COMPLETE, 'input:readbuf,authority:mutbuf,workspace:mutbuf', effects='read,write,trap')
    t.shape((('input', 320), ('authority', 1408), ('workspace', 4352)), 'produce(input,authority,workspace)')
    t.line('block produce(pi:readbuf,pa:mutbuf,pw:mutbuf)')
    a = t.op('readbuf', 'borrow.read', 'pa'); r = t.view('pw', 4096, 256, mutable=True)
    status = t.call('u64', PRODUCE, 'pi', a, r); t.end(r, a)
    t.line('  branch ' + t.eq(status, 0) + ' complete(pa,pw) refused(' + status + ')')
    t.line('block complete(ca:mutbuf,cw:mutbuf)')
    page = t.view('cw', 0, 4096, mutable=True); receipt = t.view('cw', 4096, 256)
    status = t.call('u64', PROVIDER, receipt, 'ca', page); t.end(receipt, page); t.ret(status)
    t.line('block refused(error:u64)'); t.ret('error')
    t.result('invalid', -22); t.line('end')


def compose():
    t = Text()
    t.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    t.line('exports(' + ','.join(EXPORTS) + ')')
    t.line('import ' + PROVIDER + '(readbuf,mutbuf,mutbuf) -> (u64) effects(read,write,trap)')
    helpers(t); producer(t); completion(t)
    raw = ('\n'.join(t.lines) + '\n').encode()
    contract = dict(schema='heptakernel.default-task-callback-producer-tls-v7-abi.v1', version=7,
        source=str(SOURCE.relative_to(ROOT)), source_sha256=hashlib.sha256(raw).hexdigest(),
        exports=[dict(name=PRODUCE, parameters=[6, 6, 7], root_bytes=[320, 1408, 256], result=1, effects=14),
                 dict(name=COMPLETE, parameters=[6, 7, 7], root_bytes=[320, 1408, 4352], result=1, effects=14)],
        imports=[dict(name=PROVIDER, parameters=[6, 7, 7], result=1, effects=14)],
        input=dict(magic=INPUT_MAGIC, version=7, bytes=320, fields=dict(magic=0, version=8,
            actual_tls_result=16, captured_serial=24, captured_slot=32, actual_wrapper_result=40,
            reserved_zero=[48, 56], observed_raw160=64, observed_process32=224, actual_nonblock_record64=256)),
        captured_authority=dict(bytes=1408, serial=16, slot=24, phase=56, raw_bases=[320, 480]),
        receipt=dict(bytes=256, magic=RECEIPT_MAGIC, version=6, existing_v6_format=True),
        workspace=dict(bytes=4352, parent_status_page=[0, 4096], receipt=[4096, 4352]),
        transport=dict(magic=TRANSPORT_MAGIC, version=1, context_offset=122816, bytes=64,
            fields=dict(magic=0, version=8, stage=16, original_syscall=24, begin=32, bridge=40, end=48, final=56)),
        input_provenance='Fixed caller supplies actual results and observations under exclusive stable lifetimes.',
        admission_order=['shape', 'capture_binding', 'full_width_tls', 'captured_route',
            'transport_binding_and_stage', 'full_width_end', 'authority_phase', 'frame', 'publication'],
        handled=dict(tls_result=0, authority_phase=8, wrapper_result=UNCALLED,
            stale_transport_record_ignored=True, receipt_bridge=UNCALLED, receipt_end=UNCALLED),
        delegated=dict(tls_result=1, complete_stage=3, begin=0, bridge_unsigned_bits=32,
            bridge_equals_full_end=True, wrapper_equals_final_equals_end=True,
            original_full_syscall_equals_captured=True, begin_refusal_stage=1),
        rules=dict(all_producer_refusals_preserve_all_roots=True, receipt_magic_written_last=True,
            phase8_only_raw_rax_may_differ=True, phase3_all_raw_bytes_equal=True,
            success_overwrites_complete_receipt=True, repeated_standalone_produce_is_allowed=True,
            composite_uses_unchanged_v6=True, composite_preserves_provider_partial_writes=True,
            caller_must_check_status_before_receipt_use=True),
        original_sources={str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest() for p in
            (ROOT / 'src/default_task_callback_route_tls_v6.hepta', ROOT / 'src/disk_init_usercopy_nonblock_v1.hepta')},
        scope=dict(ordinary_only=True, privileged_tls_executions=0, full_bridge_executions=0,
            default_runtime_connected=False, guest_executions=0, full_linux_acceptance='HOLD'))
    return raw, contract


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--check', action='store_true'); args = parser.parse_args()
    raw, contract = compose()
    for path, data in ((SOURCE, raw), (ABI, (json.dumps(contract, indent=2, sort_keys=True) + '\n').encode())):
        if args.check: assert path.read_bytes() == data, path
        else:
            with path.open('xb') as stream: stream.write(data)
    print(json.dumps(dict(status='CHECKED' if args.check else 'AUTHORED', source_sha256=hashlib.sha256(raw).hexdigest(),
                          source_bytes=len(raw), compiler_invocations=0, subject_calls=0), sort_keys=True))


if __name__ == '__main__': main()
