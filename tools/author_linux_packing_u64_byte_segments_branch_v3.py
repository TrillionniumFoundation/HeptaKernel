#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous numeric reflection only when the already checked orientation selects it."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def change(s,a,b):
    assert s.count(a)==1
    return s.replace(a,b)
def generate():
    s=(R/'src/linux_packing_u64_byte_segments_v1.hepta').read_text()
    assert sha(s.encode())=='03463416310ef6cff97a3ee3ef8407a7dea766661e73950382bb0858e4c2e61c'
    s=change(s,'  w_revp:u64 = call(w_logpiece) {"function":"reverse8"}\n  w_piece:u64 = select(w_reverse,w_revp,w_logpiece)\n','  w_piece:u64 = call(w_logpiece,w_reverse) {"function":"reflect_if"}\n')
    s=change(s,'  t_rev:u64 = call(t_phys) {"function":"reverse8"}\n  t_flag:u64 = bit.and(t_quirks,t_one)\n  t_reverse:bool = compare.ne(t_flag,t_zero)\n  t_byte:u64 = select(t_reverse,t_rev,t_phys)\n','  t_flag:u64 = bit.and(t_quirks,t_one)\n  t_reverse:bool = compare.ne(t_flag,t_zero)\n  t_byte:u64 = call(t_phys,t_reverse) {"function":"reflect_if"}\n')
    s=change(s,'fn reverse8(a:u64) -> (u64) effects(trap) entry(start)\nblock start(a:u64)\n','fn reflect_if(a:u64,rev:bool) -> (u64) effects(trap) entry(start)\nblock start(a:u64,rev:bool)\n  branch rev reflect(a) plain(a)\nblock plain(p:u64)\n  ret(p)\nblock reflect(a0:u64)\n')
    # The original reflection operation uses the new successor block argument.
    s=change(s,'  x1:u64 = int.shr.checked(a,one)\n','  x1:u64 = int.shr.checked(a0,one)\n')
    s=change(s,'  b1:u64 = bit.and(a,m1)\n','  b1:u64 = bit.and(a0,m1)\n')
    return s
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--check',action='store_true');a=ap.parse_args()
    s=generate();p=R/'src/linux_packing_u64_byte_segments_branch_v3.hepta'
    if a.check:assert p.read_text()==s
    else:p.write_text(s)
    print(sha(s.encode()))
if __name__=='__main__':main()
