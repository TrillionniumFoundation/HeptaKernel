#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""One ordinary bounded NUL fast path, sequential four-byte unroll without post-NUL read."""
from pathlib import Path
import sys,hashlib
ROOT=Path(__file__).resolve().parents[1]
def scan_blocks(limit_on_exhaustion):
    parts=['''block scan(s_input:readbuf,s_limit:u64,s_i:u64)
  s_four:u64 = const() {"value":4}
  s_rem:u64 = int.sub.wrap(s_limit,s_i)
  s_group:bool = compare.ge(s_rem,s_four)
  branch s_group lane0(s_input,s_limit,s_i) tail(s_input,s_limit,s_i)
''']
    for j in range(4):
        p='u'+str(j);nextblock='lane'+str(j+1) if j<3 else 'scan'
        parts.append(f'''block lane{j}({p}_input:readbuf,{p}_limit:u64,{p}_i:u64)
  {p}_at:usize = int.cast({p}_i) {{"mode":"wrap"}}
  {p}_byte:u8 = buffer.load({p}_input,{p}_at)
  {p}_zero:u8 = const() {{"value":0}}
  {p}_one:u64 = const() {{"value":1}}
  {p}_found:bool = compare.eq({p}_byte,{p}_zero)
  {p}_next:u64 = int.add.wrap({p}_i,{p}_one)
  branch {p}_found result({p}_i) {nextblock}({p}_input,{p}_limit,{p}_next)
''')
    parts.append('''block tail(t_input:readbuf,t_limit:u64,t_i:u64)
  t_more:bool = compare.lt(t_i,t_limit)
  branch t_more tail_byte(t_input,t_limit,t_i) exhausted(t_limit)
block tail_byte(b_input:readbuf,b_limit:u64,b_i:u64)
  b_at:usize = int.cast(b_i) {"mode":"wrap"}
  b_byte:u8 = buffer.load(b_input,b_at)
  b_zero:u8 = const() {"value":0}
  b_one:u64 = const() {"value":1}
  b_found:bool = compare.eq(b_byte,b_zero)
  b_next:u64 = int.add.wrap(b_i,b_one)
  branch b_found result(b_i) tail(b_input,b_limit,b_next)
block result(r_result:u64)
  ret(r_result)
''')
    parts.append('block exhausted(e_limit:u64)\n  ret(e_limit)\n' if limit_on_exhaustion else 'block exhausted(e_limit:u64)\n  bad:u64 = const() {"value":9223372036854775808}\n  ret(bad)\n')
    return ''.join(parts)+'end\n'
def generate():
    raw=(ROOT/'src/linux_string_v1.hepta').read_text()
    assert hashlib.sha256(raw.encode()).hexdigest()=='eb4d0e706dddd01a7acbc8cb7f753989cede8e7735c7c46b1f23f0e2ae1ab46a'
    start=raw.index('fn native_linux_strnlen_v1');end=raw.index('fn native_linux_memchr_v1',start)
    bound='''fn native_linux_strnlen_v1(input:readbuf,count:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,count:u64)
  raw:usize = buffer.len(input)
  len:u64 = int.cast(raw) {"mode":"wrap"}
  cap:u64 = const() {"value":65536}
  zero:u64 = const() {"value":0}
  fits:bool = compare.le(count,len)
  bounded:bool = compare.le(count,cap)
  ok:bool = bool.and(fits,bounded)
  branch ok scan(input,count,zero) invalid()
block invalid()
  bad:u64 = const() {"value":9223372036854775808}
  ret(bad)
'''+scan_blocks(True)
    bounded=raw[:start]+bound+raw[end:]
    raw=(ROOT/'src/linux_string_cstr_v1.hepta').read_text()
    assert hashlib.sha256(raw.encode()).hexdigest()=='99085c2e777190afdfa752592bde54adb2482c3e5f37865d05f7768db6bd7e6d'
    prefix=raw[:raw.index('fn native_linux_strlen_v1')]
    prefix+='''fn native_linux_strlen_v1(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  r:u64 = call(input) {"function":"nul_only_unrolled"}
  ret(r)
end
'''
    for name,mode in [('strchr',0),('strchrnul',1),('strrchr',2)]:
        prefix+=f'''fn native_linux_{name}_v1(input:readbuf,character:u64) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf,character:u64)
  c:u8 = int.cast(character) {{"mode":"wrap"}}
  zero:u8 = const() {{"value":0}}
  nul:bool = compare.eq(c,zero)
  branch nul fast(input) generic(input,character)
block fast(f_input:readbuf)
  f_rc:u64 = call(f_input) {{"function":"nul_only_unrolled"}}
  ret(f_rc)
block generic(g_input:readbuf,g_character:u64)
  g_mode:u64 = const() {{"value":{mode}}}
  g_rc:u64 = call(g_input,g_character,g_mode) {{"function":"cstr_search_v1"}}
  ret(g_rc)
end
'''
    fast='''fn nul_only_unrolled(input:readbuf) -> (u64) effects(read,trap) entry(start)
block start(input:readbuf)
  raw:usize = buffer.len(input)
  len:u64 = int.cast(raw) {"mode":"wrap"}
  cap:u64 = const() {"value":65536}
  zero:u64 = const() {"value":0}
  shorter:bool = compare.lt(len,cap)
  limit:u64 = select(shorter,len,cap)
  jump scan(input,limit,zero)
'''+scan_blocks(False)
    cstr=prefix+fast+raw[raw.index('fn cstr_search_v1'):]
    return [('src/linux_string_nul_scan_unrolled_v1.hepta',bounded),('src/linux_string_cstr_nul_scan_unrolled_v1.hepta',cstr)]
if __name__=='__main__':
    for name,data in generate():
        p=ROOT/name
        if '--check' in sys.argv:assert p.read_text()==data
        else:p.write_text(data)
        print(name,hashlib.sha256(data.encode()).hexdigest())
