#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Anonymous unsigned byte-prefix rank selection using a bounded parallel compare."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def generate():
    b=(R/'src/linux_fns64_byte_prefix_v2.hepta').read_bytes();assert hashlib.sha256(b).hexdigest()=='ae3225be6ba949320e29be3cb9172b00eb6f72da19d1b5963ad1da3be6c08e95';s=b.decode();s=s.replace('  z:u64 = const() {"value":0}\n','',1);a=s.index('  branch exists scan_byte(');e=s.index('block loop(',a)
    s=s[:a]+'''  branch exists parallel_byte(pw,pn,sums) absent()
block parallel_byte(aw:u64,an:u64,asums:u64)
  onep:u64 = const() {"value":1}
  bytefactor:u64 = const() {"value":72340172838076673}
  highmarkers:u64 = const() {"value":9259542123273814144}
  seven:u64 = const() {"value":7}
  fiftysixp:u64 = const() {"value":56}
  eightp:u64 = const() {"value":8}
  threep:u64 = const() {"value":3}
  zerop:u64 = const() {"value":0}
  byte_maskp:u64 = const() {"value":255}
  rank1:u64 = int.add.wrap(an,onep)
  ranks:u64 = int.mul.wrap(rank1,bytefactor)
  guarded:u64 = bit.or(asums,highmarkers)
  differences:u64 = int.sub.wrap(guarded,ranks)
  markers:u64 = bit.and(differences,highmarkers)
  units:u64 = int.shr.checked(markers,seven)
  allhits:u64 = int.mul.wrap(units,bytefactor)
  hits:u64 = int.shr.checked(allhits,fiftysixp)
  ordinal:u64 = int.sub.wrap(eightp,hits)
  basep:u64 = int.shl.checked(ordinal,threep)
  shiftedp:u64 = int.shr.checked(aw,basep)
  selected:u64 = bit.and(shiftedp,byte_maskp)
  firstp:bool = compare.eq(basep,zerop)
  branch firstp known(selected,an,basep,zerop) prior_byte(selected,an,basep,asums)
block prior_byte(bw:u64,bn:u64,bb:u64,bs:u64)
  eightb:u64 = const() {"value":8}
  byte_maskb:u64 = const() {"value":255}
  before_shift:u64 = int.sub.wrap(bb,eightb)
  prevshifted:u64 = int.shr.checked(bs,before_shift)
  previous:u64 = bit.and(prevshifted,byte_maskb)
  jump known(bw,bn,bb,previous)
block known(sw0:u64,sn0:u64,sbase0:u64,sprev:u64)
  local_n:u64 = int.sub.wrap(sn0,sprev)
  jump loop(sw0,local_n,sbase0)
'''+s[e:];return s
def main():
    p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=generate();f=R/'src/linux_fns64_parallel_rank_v4.hepta'
    if a.check:assert f.read_text()==s
    else:f.write_text(s)
    print(hashlib.sha256(s.encode()).hexdigest())
if __name__=='__main__':main()
