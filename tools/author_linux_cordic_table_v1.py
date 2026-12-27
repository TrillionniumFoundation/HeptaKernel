#!/usr/bin/env python3
"""Emit an ordinary balanced constant lookup for the original CORDIC table."""
import re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def table_source():
    raw=(ROOT/'tests/linux_reference/cordic_locked/lib/math/cordic.c').read_text()
    numbers=[int(x) for x in re.findall(r'\d+',raw.split('static const s32 arctan_table[] = {')[1].split('};')[0])]
    assert len(numbers)==18
    s='fn cordic_atan(iter:i64) -> (i64) effects() entry(start)\nblock start(iter:i64)\n  jump t_0_18(iter)\n'
    def node(lo,hi):
        nonlocal s
        tag=f'{lo}_{hi}'
        s+=f'block t_{tag}(a_{tag}:i64)\n'
        if hi-lo==1:
            s+=f'  v_{tag}:i64 = const() {{"value":{numbers[lo]}}}\n  ret(v_{tag})\n'
        else:
            mid=(lo+hi)//2
            s+=f'  k_{tag}:i64 = const() {{"value":{mid}}}\n  b_{tag}:bool = compare.lt(a_{tag},k_{tag})\n  branch b_{tag} t_{lo}_{mid}(a_{tag}) t_{mid}_{hi}(a_{tag})\n'
            node(lo,mid);node(mid,hi)
    node(0,18)
    return s+'end\n'
if __name__=='__main__':print(table_source(),end='')
