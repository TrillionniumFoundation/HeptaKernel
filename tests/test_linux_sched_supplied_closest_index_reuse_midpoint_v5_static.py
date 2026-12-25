#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Strict static-only replay of an ordinary anonymous numerical array candidate. No actual entry calls."""
import argparse,json,tempfile,os,re
from pathlib import Path
from test_linux_sched_nice_values_v1_native import sha,run,PIN
from linux_sched_supplied_xxh64_stack_decoder_v1 import analyze
from test_linux_sched_supplied_crc64_stack_v1 import names_count
R=Path(__file__).resolve().parents[1]
def main():
 a=argparse.ArgumentParser();a.add_argument('--compiler',required=True,type=Path);a.add_argument('--report',required=True,type=Path);p=a.parse_args()
 assert sha(p.compiler.read_bytes())==PIN
 dec=R/'tests/linux_sched_supplied_xxh64_stack_decoder_v1.py';assert sha(dec.read_bytes())=='0277c9bba4fffc7257069921211fd0513e80c0ef6567e6ac4a52a672f7ca7499'
 fs=os.statvfs(R);assert fs.f_bavail*fs.f_frsize>=int(5.3*(1<<30)) and fs.f_favail>=70000
 old=R/'src/linux_sched_supplied_closest_index_profiles_v4.hepta';new=R/'src/linux_sched_supplied_closest_index_reuse_midpoint_v5.hepta'
 source_old=old.read_bytes();source_new=new.read_bytes()
 assert source_old[source_old.index(b'block choose_pair('):source_old.index(b'fn closest_mid(')]==source_new[source_new.index(b'block choose_pair('):]
 # The original validation block retains its exact calculations and branch condition.
 o0=source_old[source_old.index(b'block next_pair('):source_old.index(b'block mid_decision(')]
 n0=source_new[source_new.index(b'block next_pair('):source_new.index(b'block mid_decision(')]
 assert o0.replace(b'mid_decision(pi,pq,pl,pf,pj,pp,current)',b'mid_decision(pi,pq,pl,pf,pj,pp,current,total,signed_p)')==n0
 results={}
 with tempfile.TemporaryDirectory(dir='/tmp') as d0:
  d=Path(d0)
  for name,source,srcpin,objpin in [('old',source_old,'318bfa9d2dc3c4c846391f6c0fc6e2290dc4e819e6748cf50577b32a99262c4b','6ab028e01094831fed3e72d88d34415c3e369ab67a4f5c14f2b1f1a719ba4188'),('new',source_new,'5126bd432cba4a04fe95d76e90a4b82fe56411a797bb57f0848b0d422298cb8d','24b2e79027d5e8e89a749305287d1a89b009c8394d0c7f4772d58054891b13f7')]:
   assert sha(source)==srcpin
   raw=[run([p.compiler.resolve()],input=source,env={'PATH':''}) for _ in range(2)];assert raw[0]==raw[1] and sha(raw[0])==objpin
   n,c=names_count([source]);entries=[]
   for k,b in enumerate(raw):
    o=d/f'{name}-{k}.o';o.write_bytes(b);so=d/f'{name}-{k}.so';run(['ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined','-o',so,o])
    assert not run(['nm','-u',so]).strip()
    try:analyze(so,c,n)
    except AssertionError as e:
     assert e.args==(('unknown opcode',['setge']),),e
     dis=run(['objdump','-d',so]);count=len(re.findall(rb'\bsetge\b',dis));assert count==5
     entries.append(dict(order=k,object_sha256=sha(b),linked_sha256=sha(so.read_bytes()),strict_status='HOLD',rejection=e.args[0],setge_sites=count))
    else:raise AssertionError('Unexpected qualification; no execution in this replay')
   results[name]=entries
 out=dict(status='HOLD',scope='ordinary anonymous supplied numeric arrays; static only; no actual candidate call',original_four_checks_and_tail_byte_identical=True,source_pins={'old':sha(source_old),'new':sha(source_new)},decoder_sha256=sha(dec.read_bytes()),results=results,actual_candidate_calls=0,actual_new_C_calls=0,strict_bound_computed=False,performance_measured=False,deployment=False)
 p.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
