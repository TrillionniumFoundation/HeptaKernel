#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Equivalent bounded anonymous prefix comparison; no compressor/state/actual data source."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
TAIL='''block loop(l_a:readbuf,l_b:readbuf,l_n:u64,l_i:u64)
  more:bool = compare.lt(l_i,l_n)
  branch more byte(l_a,l_b,l_n,l_i) finish(l_i)
block byte(x_a:readbuf,x_b:readbuf,x_n:u64,x_i:u64)
  one2:u64 = const() {"value":1}
  index:usize = int.cast(x_i) {"mode":"wrap"}
  av8:u8 = buffer.load(x_a,index)
  bv8:u8 = buffer.load(x_b,index)
  same:bool = compare.eq(av8,bv8)
  nxt:u64 = int.add.wrap(x_i,one2)
  branch same loop(x_a,x_b,x_n,nxt) finish(x_i)
block finish(value:u64)
  ret(value)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_lz4_count_supplied_values_v1.hepta').read_text();assert sha(s.encode())=='71009dbed8841d028ff6f1b877e541e29655a8c982666e26a0d1569bcb7d3df5';start=s.index('  two:u64 = const()');s=s[:start]+'''  zero:u64 = const() {"value":0}
  branch ok loop(a,b,n,zero) invalid()
'''+TAIL;s=s.replace('import native_linux_lz4_common_bytes_supplied_v1(u64,u64,u64) -> (u64) effects(trap)\n','').replace('  one:u64 = const() {"value":1}\n','',1);path=R/'src/linux_lz4_count_direct_values_v1.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
