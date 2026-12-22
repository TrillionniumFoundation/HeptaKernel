#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reduce the bootstrap coordinator's live stack without changing its protocol.

Admission and owner construction, paging, and completion finish in small helpers.
The deepest VM-init call uses its original exact loans in the entry itself.  No
provider body, contract, receipt byte, order, or fixed stack policy is changed.
"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools')]
import author_default_task_domain_bootstrap_v1 as prior

SOURCE = ROOT / 'src/default_task_domain_bootstrap_v2.hepta'
ABI = ROOT / 'compatibility/default-task-domain-bootstrap-v2-abi.json'
EXPORT = 'native_default_task_domain_bootstrap_v2'
PROFILE, IMPORTS = prior.PROFILE, prior.IMPORTS
sha, encoded = prior.sha, prior.encoded
PINS = {
    'tools/author_default_task_domain_bootstrap_v1.py': '43262b61f6c5d706922b5c8efcc9e53702e05189611bb7a44d85b6a76b65d42a',
    'src/default_task_domain_bootstrap_v1.hepta': 'a39cc40143d60f31e2d5bbfee3181fcc21eccfff618258382b577691cdcb660b',
    'compatibility/default-task-domain-bootstrap-v1-abi.json': 'ac3248819dece36661448351876103f8fb45a900e0bf4bb802e319d8c8272d89',
}


def baseline():
    pins = {}
    for name, digest in PINS.items():
        raw = (ROOT / name).read_bytes()
        assert sha(raw) == digest, name
        pins[name] = dict(bytes=len(raw), sha256=digest)
    raw = prior.SOURCE.read_bytes()
    assert raw == prior.compose() and prior.ABI.read_bytes() == encoded(prior.contract())
    pairs = re.findall(rb'(?m)^fn (\w+)\([^\n]*\n[\s\S]*?^end\n', raw)
    bodies = {name.decode(): re.search(rb'(?m)^fn ' + re.escape(name) + rb'\([^\n]*\n[\s\S]*?^end\n', raw)[0]
              for name in pairs}
    assert len(bodies) == 15
    return raw, bodies, pins


def prepare():
    t = prior.Text()
    t.line('fn db2_prepare(config:readbuf,domain:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,domain:readbuf,bundle:mutbuf)')
    status = t.call('u64', 'db1_preflight', 'config', 'domain', 'bundle')
    ok = t.op('bool', 'compare.eq', status, t.const(0))
    t.line('  branch ' + ok + ' begin(config,domain,bundle) refused(' + status + ')')
    t.line('block begin(c:readbuf,d:readbuf,b:mutbuf)')
    t.call('u64', 'db1_receipt', 'c', 'b')
    status = t.call('u64', 'db1_call_0', 'd', 'b')
    ok = t.call('bool', 'db1_result', 'b', t.const(32), t.const(2), status)
    t.line('  branch ' + ok + ' copy(d,b) refused(' + status + ')')
    t.line('block copy(copy_domain:readbuf,copy_bundle:mutbuf)')
    status = t.call('u64', 'db1_copy_domain', 'copy_domain', 'copy_bundle')
    t.line('  ret(' + status + ')')
    t.line('block refused(failure:u64)')
    t.line('  ret(failure)')
    t.line('end')
    return t.text()


def paging():
    t = prior.Text()
    t.line('fn db2_paging(config:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,bundle:mutbuf)')
    status = t.call('u64', 'db1_call_1', 'config', 'bundle')
    ok = t.call('bool', 'db1_result', 'bundle', t.const(40), t.const(3), status)
    t.line('  branch ' + ok + ' check(config,bundle) refused(' + status + ')')
    t.line('block check(check_config:readbuf,check_bundle:mutbuf)')
    status = t.call('u64', 'db1_call_2', 'check_config', 'check_bundle')
    t.call('bool', 'db1_result', 'check_bundle', t.const(48), t.const(4), status)
    t.line('  ret(' + status + ')')
    t.line('block refused(failure:u64)')
    t.line('  ret(failure)')
    t.line('end')
    return t.text()


def finish():
    t = prior.Text()
    t.line('fn db2_finish(config:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,bundle:mutbuf)')
    status = t.call('u64', 'db1_call_4', 'config', 'bundle')
    ok = t.call('bool', 'db1_result', 'bundle', t.const(64), t.const(5), status)
    t.line('  branch ' + ok + ' ready(bundle) refused(' + status + ')')
    t.line('block ready(ready_bundle:mutbuf)')
    zero = t.const(0)
    t.record('ready_bundle', 72, zero)
    t.record('ready_bundle', 24, t.const(6))
    t.line('  ret(' + zero + ')')
    t.line('block refused(failure:u64)')
    t.line('  ret(failure)')
    t.line('end')
    return t.text()


def vm_inline(bodies):
    original = bodies['db1_call_3']
    lines = original.decode().splitlines()
    assert lines[0].startswith('fn db1_call_3(') and lines[1] == 'block start(config:readbuf,bundle:mutbuf)'
    assert lines[-2:] == ['  ret(dbv25)', 'end']
    body = '\n'.join(lines[2:-2]) + '\n'
    mapping = dict(config='vm_config', bundle='vm_bundle', **{'dbv'+str(i): 'vm_v'+str(i) for i in range(19, 26)})
    result = re.sub(r'\b\w+\b', lambda m: mapping.get(m[0], m[0]), body)
    inverse = {v:k for k,v in mapping.items()}
    assert re.sub(r'\b\w+\b', lambda m: inverse.get(m[0], m[0]), result) == body
    return result


def entry(bodies):
    t = prior.Text()
    t.line('fn ' + EXPORT + '(config:readbuf,domain:readbuf,bundle:mutbuf) -> (u64) effects(read,write,trap) entry(start)')
    t.line('block start(config:readbuf,domain:readbuf,bundle:mutbuf)')
    status = t.call('u64', 'db2_prepare', 'config', 'domain', 'bundle')
    ok = t.op('bool', 'compare.eq', status, t.const(0))
    t.line('  branch ' + ok + ' paging(config,bundle) refused(' + status + ')')
    t.line('block paging(paging_config:readbuf,paging_bundle:mutbuf)')
    status = t.call('u64', 'db2_paging', 'paging_config', 'paging_bundle')
    ok = t.op('bool', 'compare.eq', status, t.const(0))
    # Explicit block roots retain the original exclusive loan/lifetime rules.
    t.line('  branch ' + ok + ' vm(paging_config,paging_bundle) refused(' + status + ')')
    t.line('block vm(vm_config:readbuf,vm_bundle:mutbuf)')
    t.lines.extend(vm_inline(bodies).rstrip('\n').splitlines())
    ok = t.call('bool', 'db1_result', 'vm_bundle', t.const(56), t.const(5), 'vm_v25')
    t.line('  branch ' + ok + ' finish(vm_config,vm_bundle) refused(vm_v25)')
    t.line('block finish(finish_config:readbuf,finish_bundle:mutbuf)')
    status = t.call('u64', 'db2_finish', 'finish_config', 'finish_bundle')
    t.line('  ret(' + status + ')')
    t.line('block refused(failure:u64)')
    t.line('  ret(failure)')
    t.line('end')
    return t.text()


def compose():
    raw, bodies, _ = baseline()
    header = raw[:raw.index(b'fn ')].replace(prior.EXPORT.encode(), EXPORT.encode())
    preserved = {name:body for name,body in bodies.items() if name not in (prior.EXPORT, 'db1_call_3')}
    result = header + entry(bodies) + prepare() + paging() + finish() + b''.join(preserved.values())
    assert len(preserved) == 13 and len(re.findall(rb'(?m)^fn ', result)) == 17
    for name, body in preserved.items():
        assert re.search(rb'(?m)^fn ' + name.encode() + rb'\([^\n]*\n[\s\S]*?^end\n', result)[0] == body
    for name, _, _ in IMPORTS:
        assert result.count(('"function":"' + name + '"').encode()) == 1
    assert not re.search(rb'\b(?:privilege|atomic)\b|\bx86\.|buffer\.address|borrow\.address', result)
    return result


def contract():
    raw, bodies, pins = baseline()
    result = copy.deepcopy(prior.contract())
    content = compose()
    result.update(schema='heptakernel.default-task-domain-bootstrap-abi.v2', export=EXPORT,
        source=dict(path=SOURCE.relative_to(ROOT).as_posix(), bytes=len(content), sha256=sha(content)))
    result['pinned_inputs'].update(pins)
    result['derivation'] = dict(predecessor_source='src/default_task_domain_bootstrap_v1.hepta',
        predecessor_source_sha256=sha(raw), predecessor_export=prior.EXPORT,
        original_files_unchanged=True, unchanged_helpers={name:dict(bytes=len(body),sha256=sha(body))
            for name,body in bodies.items() if name not in (prior.EXPORT,'db1_call_3')},
        replaced_entry=prior.EXPORT, inlined_helper='db1_call_3',
        inlined_helper_sha256=sha(bodies['db1_call_3']), exact_vm_loans_call_and_loan_ends_retained=True,
        added_helpers=['db2_prepare','db2_paging','db2_finish'],
        completed_prepare_and_paging_frames_absent_during_vm_init=True,
        byte_exact_v1_receipt=True, full_u64_provider_failures_preserved=True,
        independent_full_native_equivalence_required=True)
    assert result['receipt'] == prior.contract()['receipt']
    return result


def main():
    p = argparse.ArgumentParser()
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument('--write', action='store_true')
    group.add_argument('--check', action='store_true')
    args = p.parse_args()
    source, abi = compose(), encoded(contract())
    if args.write:
        SOURCE.write_bytes(source); ABI.write_bytes(abi)
    assert SOURCE.read_bytes() == source and ABI.read_bytes() == abi
    print(json.dumps(dict(status='PASS',source_bytes=len(source),source_sha256=sha(source),
        abi_sha256=sha(abi),unchanged_v1_helpers=13,inlined_original_helpers=1,
        imports=5,external_calls=5,receipt_unchanged=True)))


if __name__ == '__main__':
    main()
