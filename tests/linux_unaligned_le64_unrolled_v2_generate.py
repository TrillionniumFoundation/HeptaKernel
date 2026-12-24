#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Same whole ABI ordinary fixed endian candidate; only LE64 is specialized."""
from linux_string_native_v1 import ROOT,sha
from linux_unaligned_fixed_native_v1 import SRC as OLD
from pathlib import Path
import argparse,re
SRC=ROOT/'src/linux_unaligned_fixed_le64_unrolled_v2.hepta'
def gen():
    old=OLD.read_bytes();assert sha(old)=='5764339a79dfa18249fb4f5e21b0a5f15cefe3851f5a7b239df7baa42dd9710d'
    text=old.decode()
    def replace(name,body):
        nonlocal text
        pattern=r'fn '+name+r'\([^\n]+\n.*?\nend\n';text,n=re.subn(pattern,body,text,count=1,flags=re.S);assert n==1
    for op,typ,effect in (('get','readbuf','read'),('put','mutbuf','write')):
        args='buffer:'+typ+',offset:u64'+(',value:u64' if op=='put' else '');call='buffer,offset'+(',value' if op=='put' else '');block='b_buffer:'+typ+',b_offset:u64'+(',b_value:u64' if op=='put' else '');vars='b_buffer,b_offset'+(',b_value' if op=='put' else '')
        replace('native_linux_'+op+'_unaligned_le64_v1',f'''fn native_linux_{op}_unaligned_le64_v1({args}) -> (u64) effects({effect},trap) entry(start)
block start({args})
  extent0:usize = buffer.len(buffer)
  extent:u64 = int.cast(extent0) {{"mode":"wrap"}}
  width:u64 = const() {{"value":8}}
  ok:bool = call(extent,offset,width) {{"function":"fits"}}
  branch ok bytes({call}) invalid()
block bytes({block})
  result:u64 = call({vars}) {{"function":"{op}_le64_unrolled"}}
  ret(result)
block invalid()
  bad:u64 = const() {{"value":9223372036854775808}}
  ret(bad)
end
''')
    replace('native_linux_get_unaligned_le64_checked_v1','''fn native_linux_get_unaligned_le64_checked_v1(input:readbuf,offset:u64,output:mutbuf) -> (u64) effects(read,write,trap) entry(start)
block start(input:readbuf,offset:u64,output:mutbuf)
  eight:u64 = const() {"value":8}
  zero:u64 = const() {"value":0}
  in0:usize = buffer.len(input)
  out0:usize = buffer.len(output)
  in_extent:u64 = int.cast(in0) {"mode":"wrap"}
  out_extent:u64 = int.cast(out0) {"mode":"wrap"}
  in_ok:bool = call(in_extent,offset,eight) {"function":"fits"}
  out_ok:bool = call(out_extent,zero,eight) {"function":"fits"}
  ok:bool = bool.and(in_ok,out_ok)
  branch ok convert(input,offset,output) invalid()
block convert(c_input:readbuf,c_offset:u64,c_output:mutbuf)
  c_zero:u64 = const() {"value":0}
  c_value:u64 = call(c_input,c_offset) {"function":"get_le64_unrolled"}
  c_rc:u64 = call(c_output,c_zero,c_value) {"function":"put_le64_unrolled"}
  ret(c_rc)
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
end
''')
    for op,typ,effect in (('get','readbuf','read'),('put','mutbuf','write')):
        args='buffer:'+typ+',offset:u64'+(',value:u64' if op=='put' else '')
        text+=f'fn {op}_le64_unrolled({args}) -> (u64) effects({effect},trap) entry(start)\nblock start({args})\n'
        for i in range(8):
            text+=f'  i{i}:u64 = const() {{"value":{i}}}\n  at{i}:u64 = int.add.wrap(offset,i{i})\n  addr{i}:usize = int.cast(at{i}) {{"mode":"wrap"}}\n  shift{i}:u64 = const() {{"value":{8*i}}}\n'
            if op=='get':text+=f'  raw{i}:u8 = buffer.load(buffer,addr{i})\n  byte{i}:u64 = int.cast(raw{i}) {{"mode":"wrap"}}\n  part{i}:u64 = int.shl.checked(byte{i},shift{i})\n'
            else:text+=f'  part{i}:u64 = int.shr.checked(value,shift{i})\n  byte{i}:u8 = int.cast(part{i}) {{"mode":"wrap"}}\n  _ = buffer.store(buffer,addr{i},byte{i})\n'
        if op=='get':
            for i in range(1,8):text+=f'  merge{i}:u64 = bit.or({"part0" if i==1 else "merge"+str(i-1)},part{i})\n'
            text+='  ret(merge7)\nend\n'
        else:text+='  zero:u64 = const() {"value":0}\n  ret(zero)\nend\n'
    return text.encode()
def main():
    p=argparse.ArgumentParser();p.add_argument('--write',action='store_true');a=p.parse_args();data=gen()
    if a.write:SRC.write_bytes(data)
    assert data==SRC.read_bytes();print(sha(data))
if __name__=='__main__':main()
