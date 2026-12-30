#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the bcmp wrapper to the complete retained HIA memcmp definition."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_bcmp_v1.hepta"
CONTRACT = ROOT / "compatibility/native-linux-bcmp-v1-abi.json"
PARENT = ROOT / "src/linux_string_v1.hepta"
ABI = {'complete_prefix_admitted_before_load': True,
 'configuration': 'generic scalar C with CONFIG_HAVE_EFFICIENT_UNALIGNED_ACCESS undefined',
 'copied_function': 'native_linux_memcmp_v1',
 'copied_function_sha256': 'f9aaebfa25142af8bc031f1f0092a00470b1cd74ccf005e0fef40547b013f019',
 'count_bits': 64,
 'default_runtime_integrated': False,
 'exports': {'native_linux_bcmp_v1': {'effects': 10, 'parameters': [6, 6, 1]}},
 'extent_max': 9223372036854775807,
 'full_linux_acceptance': 'HOLD',
 'linux_commit': '7595a62d45ee1a2297eafa5f2ef5d0a45142d84d',
 'linux_source': 'tests/linux_reference/bitmap_replace_locked/lib/string.c',
 'linux_source_lock': 'compatibility/native-linux-bitmap-replace-v1-linux-source-lock.json',
 'parent_sha256': '7fa2175f76472b8195bcc4543dda8415f4cef14198942345efdb712689dc71c9',
 'parent_source': 'src/linux_string_v1.hepta',
 'readonly_aliases': True,
 'refusal_u64': 18446744073709551360,
 'result': 'Zero for equal admitted prefixes; exact generic first unsigned-byte difference '
           'otherwise, sign extended to u64. Refusal is separate from equality.',
 'schema': 'heptakernel.native-linux-bcmp.v1',
 'source': 'src/linux_bcmp_v1.hepta'}
WRAPPER = 'fn native_linux_bcmp_v1(left:readbuf,right:readbuf,count:u64) -> (u64) effects(read,trap) entry(start)\nblock start(left:readbuf,right:readbuf,count:u64)\n  result:u64 = call(left,right,count) {"function":"native_linux_memcmp_v1"}\n  ret(result)\nend\n'


def render():
    raw = PARENT.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == ABI["parent_sha256"], "retained memcmp parent changed"
    text = raw.decode()
    assert text.count("fn native_linux_memcmp_v1(") == 1
    start = text.index("fn native_linux_memcmp_v1(")
    stop = text.index("\nend\n", start) + 5
    body = text[start:stop]
    assert hashlib.sha256(body.encode()).hexdigest() == ABI["copied_function_sha256"]
    return text.splitlines()[0] + "\nexports(native_linux_bcmp_v1)\n" + WRAPPER + body


def check():
    assert SOURCE.read_text() == render(), "bcmp wrapper or retained full function differs"
    assert json.loads(CONTRACT.read_text()) == ABI, "bcmp ABI differs"
    return dict(status="SOURCE_PASS", hia_functions=2, exports=1,
                unchanged_parent_function=True, new_compilers=0, new_native_calls=0,
                default_runtime_integrated=False, full_linux_acceptance="HOLD")


def source_paths():
    return [Path(__file__).resolve(), SOURCE, CONTRACT, PARENT]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(check(), sort_keys=True))
