#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Write a full ordinary group only in actual replay; exact three byte stores."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
WRITE='''fn base64_write_full(output:mutbuf,nextat:u64,word:u64) -> (u64) effects(write,trap) entry(start)
block start(output:mutbuf,nextat:u64,word:u64)
  one:u64 = const() {"value":1}
  two:u64 = const() {"value":2}
  three:u64 = const() {"value":3}
  eight:u64 = const() {"value":8}
  sixteen:u64 = const() {"value":16}
  gnext:u64 = int.shr.checked(nextat,two)
  g:u64 = int.sub.wrap(gnext,one)
  pos:u64 = int.mul.wrap(g,three)
  p1:u64 = int.add.wrap(pos,one)
  p2:u64 = int.add.wrap(pos,two)
  a0:usize = int.cast(pos) {"mode":"wrap"}
  a1:usize = int.cast(p1) {"mode":"wrap"}
  a2:usize = int.cast(p2) {"mode":"wrap"}
  w0:u64 = int.shr.checked(word,sixteen)
  w1:u64 = int.shr.checked(word,eight)
  b0:u8 = int.cast(w0) {"mode":"wrap"}
  b1:u8 = int.cast(w1) {"mode":"wrap"}
  b2:u8 = int.cast(word) {"mode":"wrap"}
  _ = buffer.store(output,a0,b0)
  _ = buffer.store(output,a1,b1)
  _ = buffer.store(output,a2,b2)
  zero:u64 = const() {"value":0}
  ret(zero)
end
'''
OLD='''  a_bytes:u64 = select(a_emit,a_three,a_zero)
  a_group:u64 = int.shr.checked(a_at,a_two)
  a_pos:u64 = int.mul.wrap(a_group,a_three)
  a_result:u64 = call(a_output,a_pos,a_word,a_bytes) {"function":"base64_write_word"}
  a_nextat:u64 = int.add.wrap(a_at,a_one)
  a_nextacc:u64 = select(a_full,a_one,a_word)
  jump loop(a_output,a_input,a_ctrl,a_nextat,a_nextacc)
'''
NEW='''  a_nextat:u64 = int.add.wrap(a_at,a_one)
  a_nextacc:u64 = select(a_full,a_one,a_word)
  branch a_emit write_full(a_output,a_input,a_ctrl,a_nextat,a_word) loop(a_output,a_input,a_ctrl,a_nextat,a_nextacc)
block write_full(w_output:mutbuf,w_input:readbuf,w_ctrl:u64,w_nextat:u64,w_word:u64)
  w_one:u64 = const() {"value":1}
  w_result:u64 = call(w_output,w_nextat,w_word) {"function":"base64_write_full"}
  jump loop(w_output,w_input,w_ctrl,w_nextat,w_one)
'''
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_stack_joint_v1.hepta').read_text();assert sha(s.encode())=='e8f9db121d762f243c6422340e4fb24bcd9184baaef23725573f74958bb3672c';assert s.count(OLD)==1;s=s.replace(OLD,NEW).replace('  a_two:u64 = const() {"value":2}\n  a_three:u64 = const() {"value":3}\n  a_six:', '  a_six:');at=s.index('fn base64_write_word(');s=s[:at]+WRITE+s[at:];path=R/'src/linux_base64_decode_stream_v8.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
