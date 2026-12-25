#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Tail numeric preparation and bounded equals verification are sibling calls."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def rep(s,a,b):assert s.count(a)==1,(a,s.count(a));return s.replace(a,b)
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_base64_decode_stream_v6.hepta').read_text();assert sha(s.encode())=='956ff09b07ae05799dc5e1023049678ee1a15e93302dbf45547da9e2db11f5f4';s=rep(s,'  unit:u64 = call(input,at,rem,acc,pad) {"function":"base64_tail"}','  candidate:u64 = call(rem,acc,pad) {"function":"base64_tail"}\n  unit:u64 = call(input,at,rem,candidate) {"function":"base64_tail_equals"}')
 start=s.index('fn base64_tail(');end=s.index('fn base64_write_word(',start);t=s[start:end];t=rep(t,'fn base64_tail(input:readbuf,at:u64,rem:u64,acc:u64,pad:bool) -> (u64) effects(read,trap) entry(start)\nblock start(input:readbuf,at:u64,rem:u64,acc:u64,pad:bool)','fn base64_tail(rem:u64,acc:u64,pad:bool) -> (u64) effects(trap) entry(start)\nblock start(rem:u64,acc:u64,pad:bool)');t=rep(t,'classify(input,at,rem,acc,pad)','classify(rem,acc,pad)');t=rep(t,'block classify(c_input:readbuf,c_at:u64,c_rem:u64,c_acc:u64,c_pad:bool)','block classify(c_rem:u64,c_acc:u64,c_pad:bool)');t=rep(t,'word(c_input,c_at,c_rem,c_acc,c_bytes)','word(c_acc,c_bytes)');t=rep(t,'block word(w_input:readbuf,w_at:u64,w_rem:u64,w_acc:u64,w_bytes:u64)','block word(w_acc:u64,w_bytes:u64)');t=rep(t,'  jump verify(w_input,w_at,w_rem,w_result)','  ret(w_result)')
 a0=t.index('block verify(');a1=t.index('block good_empty()',a0);loop=t[a0:a1];t=t[:a0]+t[a1:];t+='''fn base64_tail_equals(input:readbuf,at:u64,rem:u64,unit:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,at:u64,rem:u64,unit:u64)
  zero:u64 = const() {"value":0}
  valid:bool = compare.ne(unit,zero)
  branch valid verify(input,at,rem,unit) bad()
'''+loop+'''block bad()
  bad:u64 = const() {"value":0}
  ret(bad)
end
''';s=s[:start]+t+s[end:];path=R/'src/linux_base64_decode_stream_v7.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
