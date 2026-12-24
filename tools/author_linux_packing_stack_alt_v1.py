#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same-ABI ordinary byte pack/unpack alternate with analytic partial-group preflight."""
import argparse,hashlib,re
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1];OLD=ROOT/"src/linux_packing_u64_values_v1.hepta";NEW=ROOT/"src/linux_packing_u64_stack_alt_v1.hepta"

PREFLIGHT='''fn preflight(size:u64,startbit:u64,endbit:u64,quirks:u64) -> (u64) effects(trap) entry(start)
block start(size:u64,startbit:u64,endbit:u64,quirks:u64)
  cap:u64 = const() {"value":4096}
  seven:u64 = const() {"value":7}
  sizeok:bool = compare.le(size,cap)
  quirksok:bool = compare.le(quirks,seven)
  ok:bool = bool.and(sizeok,quirksok)
  branch ok range_check(size,startbit,endbit,quirks) invalid()
block range_check(r_size:u64,r_start:u64,r_end:u64,r_quirks:u64)
  r_eight:u64 = const() {"value":8}
  r_bits:u64 = int.mul.wrap(r_size,r_eight)
  r_order:bool = compare.ge(r_start,r_end)
  r_in:bool = compare.lt(r_start,r_bits)
  r_ok:bool = bool.and(r_order,r_in)
  branch r_ok width_check(r_size,r_start,r_end,r_quirks) einval()
block width_check(w_size:u64,w_start:u64,w_end:u64,w_quirks:u64)
  w_64:u64 = const() {"value":64}
  w_diff:u64 = int.sub.wrap(w_start,w_end)
  w_ok:bool = compare.lt(w_diff,w_64)
  branch w_ok partial_check(w_size,w_start,w_end,w_quirks) erange()
block partial_check(p_size:u64,p_start:u64,p_end:u64,p_quirks:u64)
  p_three:u64 = const() {"value":3}
  p_six:u64 = const() {"value":6}
  p_two:u64 = const() {"value":2}
  p_zero:u64 = const() {"value":0}
  p_rem:u64 = bit.and(p_size,p_three)
  p_flags:u64 = bit.and(p_quirks,p_six)
  p_partial:bool = compare.ne(p_rem,p_zero)
  p_reverse_le:bool = compare.eq(p_flags,p_two)
  p_risk:bool = bool.and(p_partial,p_reverse_le)
  branch p_risk interval_check(p_size,p_start,p_end,p_rem) done()
block interval_check(i_size:u64,i_start:u64,i_end:u64,i_rem:u64)
  i_one:u64 = const() {"value":1}
  i_three:u64 = const() {"value":3}
  i_four:u64 = const() {"value":4}
  i_badlo:u64 = int.sub.wrap(i_size,i_rem)
  i_badcount:u64 = int.sub.wrap(i_four,i_rem)
  i_hi0:u64 = int.add.wrap(i_badlo,i_badcount)
  i_hi1:u64 = int.sub.wrap(i_hi0,i_one)
  i_maxbox:u64 = int.sub.wrap(i_size,i_one)
  i_over:bool = compare.gt(i_hi1,i_maxbox)
  i_badhi:u64 = select(i_over,i_maxbox,i_hi1)
  i_first:u64 = int.shr.checked(i_end,i_three)
  i_last:u64 = int.shr.checked(i_start,i_three)
  i_le:bool = compare.le(i_first,i_badhi)
  i_ge:bool = compare.ge(i_last,i_badlo)
  i_overlap:bool = bool.and(i_le,i_ge)
  branch i_overlap invalid() done()
block done()
  d_zero:u64 = const() {"value":0}
  ret(d_zero)
block einval()
  e_val:u64 = const() {"value":18446744073709551594}
  ret(e_val)
block erange()
  e_range:u64 = const() {"value":18446744073709551582}
  ret(e_range)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''

def generate():
    raw=OLD.read_bytes();assert hashlib.sha256(raw).hexdigest()=="06ae6d08f581a0c12764261986ce04e1af86d9ed6fce4231e6b52393eea28e01"
    s=raw.decode();a=s.index('fn preflight(');b=s.index('fn box_addr(');return (s[:a]+PREFLIGHT+s[b:]).encode()

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();r=generate()
    if a.check:assert NEW.read_bytes()==r
    else:NEW.write_bytes(r)
    print(hashlib.sha256(r).hexdigest())
