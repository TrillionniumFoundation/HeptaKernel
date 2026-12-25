#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Eight anonymous bytes per complete group, exact first differing offset."""
import argparse,hashlib
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
 p=argparse.ArgumentParser();p.add_argument('--check',action='store_true');a=p.parse_args();s=(R/'src/linux_lz4_count_direct_values_v1.hepta').read_text();assert sha(s.encode())=='7050f38fb40ae4217153373bdcb93e52c6d1d5fb5bc279d4bf14e0eed049e2e8'
 start=s.index('block loop(');end=s.index('block byte(',start)
 lines=['block loop(l_a:readbuf,l_b:readbuf,l_n:u64,l_i:u64)','  l_8:u64 = const() {"value":8}','  l_rem:u64 = int.sub.wrap(l_n,l_i)','  l_whole:bool = compare.ge(l_rem,l_8)','  branch l_whole group(l_a,l_b,l_n,l_i) tail(l_a,l_b,l_n,l_i)','block group(g_a:readbuf,g_b:readbuf,g_n:u64,g_i:u64)']
 for i in range(8):
  if i:lines += ['  g_k%d:u64 = const() {"value":%d}'%(i,i),f'  g_p{i}:u64 = int.add.wrap(g_i,g_k{i})']
  lines += [f'  g_idx{i}:usize = int.cast('+ (f'g_p{i}' if i else 'g_i')+') {"mode":"wrap"}',f'  g_x{i}:u8 = buffer.load(g_a,g_idx{i})',f'  g_y{i}:u8 = buffer.load(g_b,g_idx{i})',f'  g_eq{i}:bool = compare.eq(g_x{i},g_y{i})']
 lines+=['  g_ab:bool = bool.and(g_eq0,g_eq1)','  g_cd:bool = bool.and(g_eq2,g_eq3)','  g_ef:bool = bool.and(g_eq4,g_eq5)','  g_gh:bool = bool.and(g_eq6,g_eq7)','  g_abcd:bool = bool.and(g_ab,g_cd)','  g_efgh:bool = bool.and(g_ef,g_gh)','  g_all:bool = bool.and(g_abcd,g_efgh)','  g_8:u64 = const() {"value":8}','  g_next:u64 = int.add.wrap(g_i,g_8)','  branch g_all loop(g_a,g_b,g_n,g_next) mismatch(g_i,g_eq0,g_eq1,g_eq2,g_eq3,g_eq4,g_eq5,g_eq6)','block mismatch(m_i:u64,m_e0:bool,m_e1:bool,m_e2:bool,m_e3:bool,m_e4:bool,m_e5:bool,m_e6:bool)']
 for i in range(1,8):lines+=['  m_k%d:u64 = const() {"value":%d}'%(i,i),f'  m_p{i}:u64 = int.add.wrap(m_i,m_k{i})']
 for i in range(6,-1,-1):lines+=[f'  m_pick{i}:u64 = select(m_e{i},'+('m_p7' if i==6 else f'm_pick{i+1}')+','+('m_i' if i==0 else f'm_p{i}')+')']
 lines+=['  ret(m_pick0)','block tail(t_a:readbuf,t_b:readbuf,t_n:u64,t_i:u64)','  more:bool = compare.lt(t_i,t_n)','  branch more byte(t_a,t_b,t_n,t_i) finish(t_i)',''];s=s[:start]+'\n'.join(lines)+s[end:];s=s.replace('branch same loop(x_a,x_b,x_n,nxt) finish(x_i)','branch same tail(x_a,x_b,x_n,nxt) finish(x_i)');path=R/'src/linux_lz4_count_direct8_values_v1.hepta'
 if a.check:assert path.read_text()==s
 else:path.write_text(s)
 print(sha(s.encode()))
if __name__=='__main__':main()
