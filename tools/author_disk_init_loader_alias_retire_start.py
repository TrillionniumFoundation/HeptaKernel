#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author an additive loader-alias coordinator retaining the complete provider.

This is a fresh implementation after the earlier local evidence was lost.
It does not reconstruct or inherit any earlier qualification record.
"""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
HEADER = 'hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf\nexports(f0)\n'
ORIGINAL = 'src/disk_init_loader_alias_retire.hepta'
ORIGINAL_SHA256 = '5a15f50d9510ab85b8ed01509d68b9e2d333df1eb3f6e1405658d7ece33360ec'
BOOT = 'arch/x86_64/disk_init_boot.S'
BOOT_SHA256 = 'f6b7ed3d7cfb9de52354be979fbdbe641915420b65049f3eab8c6f4a57de6e99'
SOURCE = 'src/disk_init_loader_alias_retire_start.hepta'
ABI = 'compatibility/disk-init-loader-alias-retire-start-abi.json'
EXPORT = 'native_disk_init_loader_alias_retire_start'
COORDINATOR = '''fn f0(request:u64,tables:u64,receipt:u64,state:u64) -> (u64) effects(privilege,read,write,trap) entry(start)
block start(request:u64,tables:u64,receipt:u64,state:u64)
  admitted:bool = call(state,request,tables,receipt) {"function":"las_state_valid"}
  branch admitted invoke(request,tables,receipt,state) refused()
block invoke(ir:u64,it:u64,io:u64,is:u64)
  zero:u64 = const() {"value":0}
  old_count:u64 = call(is,zero) {"function":"las_retire_load64"}
  one:u64 = const() {"value":1}
  next_count:u64 = int.add.wrap(old_count,one)
  _ = call(is,zero,next_count) {"function":"las_retire_store64"}
  status:u64 = call(ir,it,io) {"function":"las_provider"}
  eight:u64 = const() {"value":8}
  _ = call(is,eight,status) {"function":"las_retire_store64"}
  ret(status)
block refused()
  invalid:u64 = const() {"value":6}
  ret(invalid)
end
fn las_state_valid(state:u64,request:u64,tables:u64,receipt:u64) -> (bool) effects() entry(start)
block start(state:u64,request:u64,tables:u64,receipt:u64)
  low:u64 = const() {"value":1048576}
  last:u64 = const() {"value":6156272}
  mask:u64 = const() {"value":7}
  zero:u64 = const() {"value":0}
  bits:u64 = bit.and(state,mask)
  above:bool = compare.ge(state,low)
  below:bool = compare.le(state,last)
  aligned:bool = compare.eq(bits,zero)
  range_ok:bool = bool.and(above,below)
  numeric_ok:bool = bool.and(range_ok,aligned)
  request_bytes:u64 = const() {"value":320}
  tables_bytes:u64 = const() {"value":24576}
  receipt_bytes:u64 = const() {"value":64}
  apart_request:bool = call(state,request,request_bytes) {"function":"las_state_apart"}
  apart_tables:bool = call(state,tables,tables_bytes) {"function":"las_state_apart"}
  apart_receipt:bool = call(state,receipt,receipt_bytes) {"function":"las_state_apart"}
  first:bool = bool.and(numeric_ok,apart_request)
  second:bool = bool.and(first,apart_tables)
  result:bool = bool.and(second,apart_receipt)
  ret(result)
end
fn las_state_apart(state:u64,other:u64,size:u64) -> (bool) effects() entry(start)
block start(state:u64,other:u64,size:u64)
  state_first:bool = compare.le(state,other)
  branch state_first before(state,other) after(state,other,size)
block before(bs:u64,bo:u64)
  distance:u64 = int.sub.wrap(bo,bs)
  state_bytes:u64 = const() {"value":16}
  apart:bool = compare.ge(distance,state_bytes)
  ret(apart)
block after(as:u64,ao:u64,an:u64)
  distance_after:u64 = int.sub.wrap(as,ao)
  apart_after:bool = compare.ge(distance_after,an)
  ret(apart_after)
end
'''
sha = lambda data: hashlib.sha256(data).hexdigest()


def retained_source(root=ROOT):
    data = (root / ORIGINAL).read_bytes()
    assert sha(data) == ORIGINAL_SHA256
    assert sha((root / BOOT).read_bytes()) == BOOT_SHA256
    original = data.decode()
    assert original.startswith(HEADER)
    body = original[len(HEADER):]
    names = re.findall(r'^fn ([A-Za-z0-9_]+)\(', body, re.MULTILINE)
    assert len(names) == len(set(names)) == 17 and names[0] == 'f0'
    mapping = {name: ('las_provider' if name == 'f0' else 'las_' + name)
               for name in names}
    pattern = r'\b(' + '|'.join(map(re.escape, mapping)) + r')\b'
    private = re.sub(pattern, lambda match: mapping[match[0]], body)
    reverse = {value: key for key, value in mapping.items()}
    pattern_back = r'\b(' + '|'.join(map(re.escape, reverse)) + r')\b'
    assert re.sub(pattern_back, lambda match: reverse[match[0]], private) == body
    return body, private, mapping


def function_body(text, name):
    found = re.findall(r'^fn ' + re.escape(name) + r'\(.*?^end\n',
                       text, re.MULTILINE | re.DOTALL)
    assert len(found) == 1
    return found[0]


def source(root=ROOT):
    return (HEADER + COORDINATOR + retained_source(root)[1]).encode()


def contract(root=ROOT):
    body, private, mapping = retained_source(root)
    return dict(
        schema='heptakernel.disk-init-loader-alias-retire-start-abi.v1',
        source=SOURCE, source_sha256=sha(source(root)),
        profile='hepta.hia.program.kernel-tlb.v1', export=EXPORT,
        parameters=['request:u64', 'tables:u64', 'receipt:u64', 'state:u64'],
        result='u64', root_bytes=[320, 24576, 64, 16],
        root_alignments=[8, 4096, 8, 8], state_range=[0x100000, 0x5df000],
        state_words=['wrapped_call_count', 'full_provider_status'],
        state_refusal=6, counter_bits=64, status_bits=64,
        call_order=['load-count', 'publish-wrapped-count', 'call-exact-provider',
                    'publish-full-status', 'return-full-status'],
        state_admission_before_memory_access=True,
        state_disjointness_uses_ordered_subtraction=True,
        state_admission_checks_provider_root_disjointness=True,
        state_admission_does_not_replace_provider_admission=True,
        provider_arguments_unchanged=True,
        provider_called_once_per_admitted_state=True,
        previous_status_preserved_until_provider_returns=True,
        publication_uses_original_read32_write32_pairs=True,
        atomic_multiword_publication=False,
        caller_preconditions=[
            'All four roots name caller-owned resident storage with the declared extents; numeric checks do not prove provenance.',
            'The observation root is writable and disjoint from all provider roots, executable text and every active stack.',
            'One exclusive BSP caller excludes concurrent and NMI/reentrant access to the observation words and retiring aliases.',
            'Original provider prerequisites remain, including completed ELF fills, an immutable paging request and genuinely owned frames.',
            'Observation, code, stack and provider-root mappings survive all five alias removals.',
            'A runtime caller retains a full-u64 success-only continuation guard.'],
        predecessor_boot=dict(source=BOOT, sha256=BOOT_SHA256),
        retained_provider=dict(source=ORIGINAL, source_sha256=ORIGINAL_SHA256,
            function_count=17, original_body_sha256=sha(body.encode()),
            private_body_sha256=sha(private.encode()), renames=mapping),
        external_imports=0, new_ordinary_graphs=0,
        mixed_native_prelink_gate_claimed=False,
        default_runtime_qualified=False, full_linux_acceptance='HOLD')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--check', action='store_true')
    args = p.parse_args()
    outputs = {ROOT / SOURCE: source(),
               ROOT / ABI: (json.dumps(contract(), sort_keys=True, indent=2) + '\n').encode()}
    if args.check:
        for path, data in outputs.items():
            assert path.read_bytes() == data, str(path)
    else:
        for path in outputs:
            assert not path.exists(), ('create-only author output', str(path))
        for path, data in outputs.items():
            with path.open('xb') as stream:
                stream.write(data)
    print(json.dumps(dict(status='SOURCE_TEXT_MATCH', source_sha256=sha(source()),
                         native_entries=0)))


if __name__ == '__main__':
    main()
