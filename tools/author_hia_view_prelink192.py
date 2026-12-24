#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Separate neutral ordinary 192-object metadata profile from fixed 64 source."""
from __future__ import annotations
import argparse,ast,hashlib,json,re
from pathlib import Path
import author_hia_view_prelink64 as previous
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'src/hia_view_prelink64.hepta'
BASE_SHA='9fcb7fc02002983b6a69a37fcc895271bac5c96de4c46d6ec77e6f21a0ac0532'
HIGH_SHA='985c19028162ad82ea923dc833eecc8cb30920e70d9a745963306d65a92cb712'
CAPACITY=192;OUTPUT=1600;WORKSPACE=131072
LAYOUT={'header':[0,256],'object_rows':[256,37120],'abi_records':[40960,73728],'dependencies':[73728,110592],'finished':[111000,111192],'order':[111200,112736]}
REPLACEMENTS=(
 ('count > 64','count > 192',1),
 ('length(o) != 576','length(o) != 1600',1),
 ('length(w) != 65536','length(w) != 131072',1),
 ('fill_range(o, 0, 576, 0)','fill_range(o, 0, 1600, 0)',1),
 ('fill_range(w, 0, 65536, 0)','fill_range(w, 0, 131072, 0)',1),
 ('16384 +','40960 +',6),('16392 +','40968 +',3),('16400 +','40976 +',1),
 ('49152 + j * 64 + found','73728 + j * 192 + found',1),
 ('49152 + i * 64 + j','73728 + i * 192 + j',1),
 ('53300 +','111000 +',3),('53400 +','111200 +',2),
)
SITES=(
 ('f0','v5',576,1600,'exact output root length'),
 ('f0','v17',65536,131072,'exact workspace root length'),
 ('f0','v78',64,192,'count upper bound'),
 ('f0','v108',65536,131072,'workspace clear length'),
 ('f0','v339',576,1600,'success output clear length'),
 ('f0','v385',53400,111200,'output order workspace read'),
 ('f10','v192',16384,40960,'records pointer'),
 ('f10','v201',16392,40968,'records object row'),
 ('f12','v312',16384,40960,'reloc import record pointer'),
 ('f12','v362',16384,40960,'reloc typed record pointer'),
 ('f15','v27',16384,40960,'resolve first record'),
 ('f15','v57',16384,40960,'resolve second record'),
 ('f15','v162',16384,40960,'resolve matched record'),
 ('f15','v187',16400,40976,'resolve matched index'),
 ('f15','v192',16392,40968,'two shared object-row lookup bases'),
 ('f15','v290',49152,73728,'dependency matrix base store'),
 ('f15','v291',64,192,'dependency matrix stride store'),
 ('f16','v45',53300,111000,'unfinished flag read'),
 ('f16','v87',49152,73728,'dependency matrix base load'),
 ('f16','v88',64,192,'dependency matrix stride load'),
 ('f16','v111',53300,111000,'prerequisite flag read'),
 ('f16','v136',53300,111000,'finished flag write'),
 ('f16','v141',53400,111200,'order slot store'),
)
def sha(b):return hashlib.sha256(b).hexdigest()
def validate_layout():
 spans=sorted((a,b) for a,b in LAYOUT.values());assert all(0<=a<b<=WORKSPACE for a,b in spans)
 assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
 assert LAYOUT['object_rows'][1]-256==CAPACITY*192 and LAYOUT['abi_records'][1]-40960==1024*32
 assert LAYOUT['dependencies'][1]-73728==CAPACITY*CAPACITY
 assert LAYOUT['finished'][1]-111000==CAPACITY and LAYOUT['order'][1]-111200==CAPACITY*8
 assert 32+CAPACITY*8<=OUTPUT
 # Even before alignment, the old 64 KiB workspace cannot host unchanged layout.
 assert minimal_layout(128)==75136 and minimal_layout(192)==108480 and minimal_layout(192)>65536
 return LAYOUT
def minimal_layout(n):return 256+n*192+1024*32+n*n+n+n*8
def high():
 text=previous.high();assert sha(text.encode())==HIGH_SHA
 for a,b,n in REPLACEMENTS:
  assert text.count(a)==n,(a,text.count(a),n);text=text.replace(a,b)
 assert len([x for x in ast.parse(text).body if isinstance(x,ast.FunctionDef)])==19
 return text
def source():
 raw=BASE.read_bytes();assert sha(raw)==BASE_SHA
 names=[x.name for x in ast.parse(previous.high()).body if isinstance(x,ast.FunctionDef)]
 assert names[0]=='compile' and names[10]=='object_records' and names[12]=='object_relocations' and names[15:17]==['resolve','topology']
 sites={(f,v):(a,b,n) for f,v,a,b,n in SITES};assert len(sites)==23
 seen=set();out=[];f=None
 for l in raw.decode().splitlines(keepends=True):
  m=re.match(r'fn (f\d+)\(',l)
  if m:f=m[1]
  m=re.fullmatch(r'  (v\d+):u64 = const\(\) \{"value":(\d+)\}\n',l)
  if m and (f,m[1]) in sites:
   key=(f,m[1]);a,b,_=sites[key];assert int(m[2])==a and key not in seen
   l=l.replace('{"value":'+str(a)+'}','{"value":'+str(b)+'}');seen.add(key)
  out.append(l)
 assert seen==set(sites);wire=''.join(out).encode()
 assert len(wire.splitlines())==len(raw.splitlines()) and sum(x!=y for x,y in zip(wire.splitlines(),raw.splitlines()))==23
 validate_layout();high()
 return wire
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',required=True,type=Path);a=p.parse_args();assert __debug__;a.output.mkdir(exist_ok=False,parents=True)
 wire=source();h=high();(a.output/'prelink.hepta').write_bytes(wire);(a.output/'authoring-source.txt').write_text(h)
 report={'base_rendered_sha256':BASE_SHA,'base_high_level_sha256':HIGH_SHA,'new_rendered_sha256':sha(wire),'new_high_level_sha256':sha(h.encode()),'changed_SSA_constants':SITES,'high_level_exact_replacements':REPLACEMENTS,'layout':LAYOUT,'minimal_unaligned_layout_bytes_128':minimal_layout(128),'minimal_unaligned_layout_bytes_192':minimal_layout(192),'old_workspace_65536_insufficient':True,'new_workspace_bytes':WORKSPACE,'new_output_bytes':OUTPUT,'scope':'neutral ordinary metadata only','renderer_used':False,'old_profiles_unchanged':True}
 (a.output/'authoring-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n');print(sha(wire))
if __name__=='__main__':main()
