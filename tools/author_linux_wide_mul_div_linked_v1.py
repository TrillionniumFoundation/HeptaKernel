#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Mechanically move original verified wide divide onto shared typed high/low product."""
import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
NAMES={
 'native_linux_mul_u64_add_u64_div_u64_generic_scalar_v1':'native_linux_mul_u64_add_u64_div_u64_generic_linked_v1',
 'native_linux_mul_u64_u64_div_u64_scalar_v1':'native_linux_mul_u64_u64_div_u64_linked_v1',
 'native_linux_mul_u64_add_u64_div_u64_fit_scalar_v1':'native_linux_mul_u64_add_u64_div_u64_fit_linked_v1',
 'native_linux_wide_mul_div_values_v1':'native_linux_wide_mul_div_linked_values_v1',
}
def renamed(s):
    for a,b in NAMES.items():s=s.replace(a,b)
    return s
def provider():
    raw=(ROOT/'src/linux_wide_mul_div_scalar_v1.hepta').read_text().split('\nfn wide_high(',1)[0]+'\n'
    raw=renamed(raw)
    exp=raw.index('\nfn ')
    raw=raw[:exp]+'''
import native_linux_wide_product_low_v1(u64,u64,u64) -> (u64) effects()
import native_linux_wide_product_high_v1(u64,u64,u64) -> (u64) effects(trap)'''+raw[exp:]
    original='  product:u64 = int.mul.wrap(a,b)\n  lo:u64 = int.add.wrap(product,c)'
    assert raw.count(original)==1 and raw.count('"function":"wide_high"')==2
    raw=raw.replace(original,'  lo:u64 = call(a,b,c) {"function":"native_linux_wide_product_low_v1"}')
    raw=raw.replace('"function":"wide_high"','"function":"native_linux_wide_product_high_v1"')
    return raw
def adapter():
    return renamed((ROOT/'src/linux_wide_mul_div_values_v1.hepta').read_text())
if __name__=='__main__':
    assert len(sys.argv)==2 and sys.argv[1] in ('provider','adapter')
    print(provider() if sys.argv[1]=='provider' else adapter(),end='')
