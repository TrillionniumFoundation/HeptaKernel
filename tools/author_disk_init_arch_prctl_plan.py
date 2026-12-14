#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author ordinary FS/GS plans; the released native HIA compiler emits code."""
from __future__ import annotations
import argparse, hashlib, json, re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'src/disk_init_arch_prctl_plan.hepta'
ABI = ROOT / 'compatibility/disk-init-arch-prctl-plan-abi.json'
HELPERS = ROOT / 'src/disk_init_callback_finish.hepta'
HELPER_SHA = 'ae67bf920330d8a1dca46ad774cacd2f74caf999d649c0e327ce40afb0558330'
PLAN = 'native_disk_init_arch_prctl_plan'
VALIDATE = 'native_disk_init_arch_prctl_validate'
EXPORTS = (PLAN, VALIDATE)
MASK = (1 << 64) - 1
LIMIT = (1 << 47) - 4096
LINUX = '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d'
REFERENCE_ROOT = ROOT / 'tests/linux_reference/arch_prctl_locked'
PRIMARY = [
    {
        "path": "arch/x86/kernel/process_64.c",
        "git_blob": "2bce7b3f97ede75c37a8072872b6aa3723e0c6f5"
    },
    {
        "path": "arch/x86/include/uapi/asm/prctl.h",
        "git_blob": "384e2cc6ac190d1d8683f1e657ef0b2be57c6a9f"
    },
    {
        "path": "arch/x86/include/asm/page_64.h",
        "git_blob": "1895c207f629a1b49e07df2b7022102f4e946ff6"
    },
    {
        "path": "arch/x86/include/asm/page_64_types.h",
        "git_blob": "7400dab373fe73a81b13c0c3dfc9c5dd457b0588"
    },
    {
        "path": "arch/x86/kernel/process.c",
        "git_blob": "346c438ac88019bed0a572b0df8e00e0cac370aa"
    },
    {
        "path": "arch/x86/include/asm/uaccess.h",
        "git_blob": "3a0dd3c2b233e4dbcf134d3ad0e469a3dcc2f09e"
    },
    {
        "path": "arch/x86/include/asm/fsgsbase.h",
        "git_blob": "70ff4ef457b1e02922a0776ac0dced55a02904f6"
    }
]
FIELDS = ['version', 'option_low32', 'action', 'planned_result', 'raw_option',
          'raw_argument', 'old_fs_base', 'old_gs_base', 'old_fs_selector',
          'old_gs_selector', 'next_fs_base', 'next_gs_base', 'next_fs_selector',
          'next_gs_selector', 'copy_target', 'copy_value', 'copy_bytes',
          'inactive_or_fs_msr', 'hardware_apply_pending', 'copyout_pending']
sha = lambda data: hashlib.sha256(data).hexdigest()

class Text:
    def __init__(self): self.lines, self.serial = [], 0
    def line(self, text): self.lines.append(text)
    def value(self, kind, expression):
        self.serial += 1
        name = 'ap_v' + str(self.serial)
        self.line('  ' + name + ':' + kind + ' = ' + expression)
        return name
    def c(self, value, kind='u64'):
        return self.value(kind, 'const() ' + json.dumps({'value': value}, separators=(',', ':')))
    def op(self, kind, operation, *args):
        return self.value(kind, operation + '(' + ','.join(args) + ')')
    def cast(self, kind, value):
        return self.value(kind, 'int.cast(' + value + ') {"mode":"wrap"}')
    def call(self, kind, name, *args):
        return self.value(kind, 'call(' + ','.join(args) + ') ' +
                          json.dumps({'function': name}, separators=(',', ':')))
    def read(self, root, at):
        return self.call('u64', 'ap_read', root, self.c(at, 'usize') if isinstance(at, int) else at)
    def eq(self, value, literal):
        return self.op('bool', 'compare.eq', value, self.c(literal))
    def all(self, *values):
        result = values[0]
        for value in values[1:]: result = self.op('bool', 'bool.and', result, value)
        return result
    def either(self, *values):
        result = values[0]
        for value in values[1:]: result = self.op('bool', 'bool.or', result, value)
        return result
    def ret(self, value): self.line('  ret(' + value + ')')
    def text(self): return ('\n'.join(self.lines) + '\n').encode()

def public(t, name, readonly):
    third = 'readbuf' if readonly else 'mutbuf'
    effects = 'read,trap' if readonly else 'read,write,trap'
    t.line(f'fn {name}(request:readbuf,snapshot:readbuf,plan:{third}) -> (u64) effects({effects}) entry(start)')
    t.line(f'block start(request:readbuf,snapshot:readbuf,plan:{third})')
    checks = []
    for root, size in [('request', 16), ('snapshot', 32), ('plan', 160)]:
        checks.append(t.op('bool', 'compare.eq', t.op('usize', 'buffer.len', root), t.c(size, 'usize')))
    t.line('  branch ' + t.all(*checks) + ' select(request,snapshot,plan) invalid()')
    t.line(f'block select(q1:readbuf,s1:readbuf,p1:{third})')
    action = t.call('u64', 'ap_action', t.read('q1', 0))
    handled = t.op('bool', 'compare.gt', action, t.c(0))
    t.line('  branch ' + handled + ' state(q1,s1,p1) unhandled()')
    t.line(f'block state(q2:readbuf,s2:readbuf,p2:{third})')
    selectors = [t.op('bool', 'compare.le', t.read('s2', at), t.c(65535)) for at in (16, 24)]
    zero = t.c(0)
    t.line('  branch ' + t.all(*selectors) + f' loop(q2,s2,p2,{zero}) invalid()')
    t.line(f'block loop(q3:readbuf,s3:readbuf,p3:{third},i3:u64)')
    more = t.op('bool', 'compare.lt', 'i3', t.c(20))
    t.line('  branch ' + more + ' word(q3,s3,p3,i3) done()')
    t.line(f'block word(q4:readbuf,s4:readbuf,p4:{third},i4:u64)')
    expected = t.call('u64', 'ap_expected', 'q4', 's4', 'i4')
    at = t.cast('usize', t.op('u64', 'int.mul.wrap', 'i4', t.c(8)))
    following = t.op('u64', 'int.add.wrap', 'i4', t.c(1))
    if readonly:
        matches = t.op('bool', 'compare.eq', t.read('p4', at), expected)
        t.line('  branch ' + matches + f' loop(q4,s4,p4,{following}) stale()')
    else:
        t.call('u32', 'ap_write', 'p4', at, expected)
        t.line(f'  jump loop(q4,s4,p4,{following})')
    endings = [('done', 0), ('invalid', MASK - 21), ('unhandled', 1)]
    if readonly: endings.append(('stale', MASK - 115))
    for label, result in endings:
        t.line('block ' + label + '()'); t.ret(t.c(result))
    t.line('end')

def action(t):
    t.line('fn ap_action(option:u64) -> (u64) effects(trap) entry(start)')
    t.line('block start(option:u64)')
    normalized = t.op('u64', 'bit.and', 'option', t.c(0xffffffff))
    t.line('  jump code0(' + normalized + ')')
    for index, (option, value) in enumerate([(0x1002, 1), (0x1001, 2), (0x1003, 3), (0x1004, 4)]):
        n = 'a' + str(index)
        t.line(f'block code{index}({n}:u64)')
        match = t.eq(n, option)
        alternative = f'code{index+1}({n})' if index != 3 else 'absent()'
        t.line(f'  branch {match} action{index}() {alternative}')
        t.line(f'block action{index}()'); t.ret(t.c(value))
    t.line('block absent()'); t.ret(t.c(0)); t.line('end')

def planned_result(t):
    t.line('fn ap_result(q:readbuf) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf)')
    a = t.call('u64', 'ap_action', t.read('q', 0))
    is_set = t.either(t.eq(a, 1), t.eq(a, 2))
    forbidden = t.op('bool', 'compare.ge', t.read('q', 8), t.c(LIMIT))
    t.line('  branch ' + t.all(is_set, forbidden) + ' denied() accepted()')
    t.line('block denied()'); t.ret(t.c(MASK))
    t.line('block accepted()'); t.ret(t.c(0)); t.line('end')

def proposed(t):
    t.line('fn ap_proposed(q:readbuf,s:readbuf,field:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf,s:readbuf,field:u64)')
    a = t.call('u64', 'ap_action', t.read('q', 0))
    fs_field = t.either(t.eq('field', 0), t.eq('field', 2))
    gs_field = t.either(t.eq('field', 1), t.eq('field', 3))
    selected = t.either(t.all(t.eq(a, 1), fs_field), t.all(t.eq(a, 2), gs_field))
    argument = t.read('q', 8)
    allowed = t.op('bool', 'compare.lt', argument, t.c(LIMIT))
    t.line('  branch ' + t.all(selected, allowed) + ' changed(q,field) retained(s,field)')
    t.line('block changed(cq:readbuf,cf:u64)')
    is_base = t.op('bool', 'compare.lt', 'cf', t.c(2))
    t.line('  branch ' + is_base + ' base(cq) selector()')
    t.line('block base(bq:readbuf)'); t.ret(t.read('bq', 8))
    t.line('block selector()'); t.ret(t.c(0))
    t.line('block retained(rs:readbuf,rf:u64)')
    offset = t.cast('usize', t.op('u64', 'int.mul.wrap', 'rf', t.c(8)))
    t.ret(t.read('rs', offset)); t.line('end')

def get_piece(t):
    t.line('fn ap_get(q:readbuf,s:readbuf,piece:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf,s:readbuf,piece:u64)')
    a = t.call('u64', 'ap_action', t.read('q', 0))
    is_get = t.either(t.eq(a, 3), t.eq(a, 4))
    t.line('  branch ' + is_get + f' select(q,s,piece,{a}) zero()')
    t.line('block select(gq:readbuf,gs:readbuf,gp:u64,ga:u64)')
    target = t.eq('gp', 0)
    t.line('  branch ' + target + ' target(gq) select_value(gs,gp,ga)')
    t.line('block target(tq:readbuf)'); t.ret(t.read('tq', 8))
    t.line('block select_value(vs:readbuf,vp:u64,va:u64)')
    value = t.eq('vp', 1)
    t.line('  branch ' + value + ' value(vs,va) size(vp)')
    t.line('block value(bs:readbuf,ba:u64)')
    fs = t.eq('ba', 3)
    t.line('  branch ' + fs + ' fs(bs) gs(bs)')
    t.line('block fs(fsroot:readbuf)'); t.ret(t.read('fsroot', 0))
    t.line('block gs(gsroot:readbuf)'); t.ret(t.read('gsroot', 8))
    t.line('block size(sp:u64)')
    sized = t.eq('sp', 2)
    t.line('  branch ' + sized + ' bytes() pending()')
    t.line('block bytes()'); t.ret(t.c(8))
    t.line('block pending()'); t.ret(t.c(1))
    t.line('block zero()'); t.ret(t.c(0)); t.line('end')

def set_piece(t):
    t.line('fn ap_set(q:readbuf,piece:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf,piece:u64)')
    a = t.call('u64', 'ap_action', t.read('q', 0))
    is_set = t.either(t.eq(a, 1), t.eq(a, 2))
    allowed = t.op('bool', 'compare.lt', t.read('q', 8), t.c(LIMIT))
    t.line('  branch ' + t.all(is_set, allowed) + f' selected(piece,{a}) zero()')
    t.line('block selected(sp:u64,sa:u64)')
    pending = t.eq('sp', 1)
    t.line('  branch ' + pending + ' pending() msr(sa)')
    t.line('block pending()'); t.ret(t.c(1))
    t.line('block msr(ma:u64)')
    fs = t.eq('ma', 1)
    t.line('  branch ' + fs + ' fs() gs()')
    t.line('block fs()'); t.ret(t.c(0xc0000100))
    t.line('block gs()'); t.ret(t.c(0xc0000102))
    t.line('block zero()'); t.ret(t.c(0)); t.line('end')

def expected(t):
    t.line('fn ap_expected(q:readbuf,s:readbuf,field:u64) -> (u64) effects(read,trap) entry(start)')
    t.line('block start(q:readbuf,s:readbuf,field:u64)')
    t.line('  jump select0(q,s,field)')
    for index in range(20):
        q, s, field = ('eq' + str(index), 'es' + str(index), 'ef' + str(index))
        t.line(f'block select{index}({q}:readbuf,{s}:readbuf,{field}:u64)')
        match = t.eq(field, index)
        alternative = f'select{index+1}({q},{s},{field})' if index < 19 else 'outside()'
        t.line(f'  branch {match} field{index}({q},{s}) {alternative}')
        q, s = 'wq' + str(index), 'ws' + str(index)
        t.line(f'block field{index}({q}:readbuf,{s}:readbuf)')
        if index == 0: value = t.c(1)
        elif index == 1: value = t.op('u64', 'bit.and', t.read(q, 0), t.c(0xffffffff))
        elif index == 2: value = t.call('u64', 'ap_action', t.read(q, 0))
        elif index == 3: value = t.call('u64', 'ap_result', q)
        elif index in (4, 5): value = t.read(q, (index - 4) * 8)
        elif 6 <= index <= 9: value = t.read(s, (index - 6) * 8)
        elif 10 <= index <= 13: value = t.call('u64', 'ap_proposed', q, s, t.c(index - 10))
        elif 14 <= index <= 16: value = t.call('u64', 'ap_get', q, s, t.c(index - 14))
        elif index in (17, 18): value = t.call('u64', 'ap_set', q, t.c(index - 17))
        else: value = t.call('u64', 'ap_get', q, s, t.c(3))
        t.ret(value)
    t.line('block outside()'); t.ret(t.c(0)); t.line('end')

def compose():
    original = HELPERS.read_bytes()
    assert sha(original) == HELPER_SHA
    helpers = dict((name.decode(), body) for body, name in re.findall(
        rb'^(fn ([A-Za-z0-9_]+)\(.*?^end\n)', original, re.M | re.S))
    retained = {}
    t = Text()
    t.line('hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf')
    t.line('exports(' + ','.join(EXPORTS) + ')')
    public(t, PLAN, False); public(t, VALIDATE, True)
    action(t); planned_result(t); proposed(t); get_piece(t); set_piece(t); expected(t)
    raw = t.text()
    for before, after in [('callback_finish_read_word', 'ap_read'), ('callback_finish_write_word', 'ap_write')]:
        body = helpers[before]
        raw += body.replace(before.encode(), after.encode())
        retained[after] = dict(source=str(HELPERS.relative_to(ROOT)), function=before,
            bytes=len(body), sha256=sha(body), only_function_name_renamed=True)
    primary = []
    for row in PRIMARY:
        path = REFERENCE_ROOT / row['path']; data = path.read_bytes()
        oid = hashlib.sha1(b'blob ' + str(len(data)).encode() + b'\0' + data).hexdigest()
        assert oid == row['git_blob'], row['path']
        primary.append(dict(path=str(path.relative_to(ROOT)), upstream_path=row['path'],
            git_blob=oid, bytes=len(data), sha256=sha(data)))
    c = dict(schema='heptakernel.disk-init-arch-prctl-plan-abi.v1', source=str(SOURCE.relative_to(ROOT)),
        source_sha256=sha(raw), profile='hepta.hia.program.disjoint.v1', exports=list(EXPORTS),
        parameters={PLAN:['readbuf','readbuf','mutbuf'],VALIDATE:['readbuf','readbuf','readbuf']},
        result='u64', effect_masks={PLAN:14,VALIDATE:10}, public_register_words=6,
        exact_root_bytes=[16,32,160], snapshot_fields=['fs_base','gs_base','fs_selector','gs_selector'],
        plan_word_fields=FIELDS, word_bytes=8, action_codes={'SET_FS':1,'SET_GS':2,'GET_FS':3,'GET_GS':4},
        option_codes={'SET_GS':4097,'SET_FS':4098,'GET_FS':4099,'GET_GS':4100},
        statuses=dict(prepared_or_validated=0,not_handled=1,invalid_shape_or_snapshot=-22,stale_plan=-116),
        set_denied_planned_linux_result=-1, option_low32=True, full_request_identity_retained=True,
        page_bytes=4096, virtual_address_bits=48, task_size_max=LIMIT, set_base_exclusive_upper_bound=True,
        fs_msr=0xc0000100,inactive_user_gs_msr=0xc0000102,active_kernel_gs_msr_never_selected=0xc0000101,
        selector_max=65535, accepted_set_clears_selected_selector=True,
        snapshot_bases_not_restricted_by_set_limit=True,
        get_copy_bytes=8, get_address_is_opaque_scalar=True, get_planned_zero_requires_successful_copyout=True,
        unhandled_and_internal_refusal_preserve_entire_plan=True, readonly_validator_recomputes_all_words=True,
        full_snapshot_request_and_plan_freshness_checked=True,
        freshness_is_snapshot_bytes_only=True, full_task_identity_or_concurrency_proof=False,
        pairwise_disjoint_roots_required=True, authoritative_hardware_or_task_snapshot_required=True,
        nonzero_selector_snapshot_cannot_assume_cached_thread_base=True,
        scope=dict(ordinary_data_only=True, four_level_4k_profile_only=True,
            no_process_dispatch_integration=True, hardware_commit_pending=True,
            get_copyout_pending=True, actual_arch_prctl_calls=0, privileged_operations=0,
            hardware_register_accesses=0, user_pointer_dereferences=0, guest_executions=0,
            concurrent_or_nested_invocations_qualified=False),
        closed_graph=dict(objects=1,abi_records=2,rel32_calls=0,native_gate_capacity=24),
        linux_baseline=LINUX, primary_sources=primary, retained_helpers=retained,
        runtime_qualified=False, full_linux_acceptance='HOLD')
    return raw, c

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--write',action='store_true')
    args=ap.parse_args();source,contract=compose()
    abi=(json.dumps(contract,indent=2,sort_keys=True)+'\n').encode()
    if args.write:
        SOURCE.write_bytes(source); ABI.write_bytes(abi)
    else:
        assert SOURCE.read_bytes()==source and ABI.read_bytes()==abi
    print(json.dumps(dict(source_bytes=len(source),source_sha256=sha(source),
        primary_files=len(contract['primary_sources']),exports=list(EXPORTS),
        mode='written' if args.write else 'verified')))
if __name__=='__main__':main()
