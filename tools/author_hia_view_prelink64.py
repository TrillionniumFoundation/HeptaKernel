#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Author a separate ordinary 64-object view prelink from exact rendered 32 source.

The original high-level author is available; the external renderer is not a
requirement. Every replacement is locked to its exact original function/SSA
constant, with independent high-level semantic sites documented below.
"""
from __future__ import annotations
import argparse,ast,hashlib,json,re
from pathlib import Path
import author_hia_view_prelink32 as previous
ROOT=Path(__file__).resolve().parents[1]
BASE=ROOT/'src/hia_view_prelink32.hepta'
BASE_SHA='917036282f62fe65766ae357827629bd956b2e502b0df1487a2fd0d7f5a9595d'
HIGH_SHA='10ce264e5a85747ebb3ceca4abad17c9749538981cb615af3855a95b1ee3c43d'
LAYOUT={'header':[0,256],'object_rows':[256,12544],'abi_records':[16384,49152],'dependencies':[49152,53248],'finished':[53300,53364],'order':[53400,53912]}
REPLACEMENTS=(
 ('count > 32','count > 64',1),
 ('length(o) != 320','length(o) != 576',1),
 ('fill_range(o, 0, 320, 0)','fill_range(o, 0, 576, 0)',1),
 ('8192 +','16384 +',6),('8200 +','16392 +',3),('8208 +','16400 +',1),
 ('40960 + j * 32 + found','49152 + j * 64 + found',1),
 ('40960 + i * 32 + j','49152 + i * 64 + j',1),
 ('42000 +','53300 +',3),('42112 +','53400 +',2),
)
# Exactly the 21 SSA constants that implement the high-level replacements.
# resolve/v192 is commoned: the same constant feeds both object-row lookup sites.
SITES=(
 ('f0','v5',320,576,'compile output root exact length'),
 ('f0','v78',32,64,'compile count upper bound'),
 ('f0','v339',320,576,'compile success output clear length'),
 ('f0','v385',42112,53400,'compile output order workspace read'),
 ('f10','v192',8192,16384,'object_records pool entry pointer'),
 ('f10','v201',8200,16392,'object_records pool row pointer'),
 ('f12','v312',8192,16384,'object_relocations import record pointer'),
 ('f12','v362',8192,16384,'object_relocations typed record pointer'),
 ('f15','v27',8192,16384,'resolve first record'),
 ('f15','v57',8192,16384,'resolve second record'),
 ('f15','v162',8192,16384,'resolve matched provider record'),
 ('f15','v187',8208,16400,'resolve matched record index store'),
 ('f15','v192',8200,16392,'resolve shared two object-row lookup bases'),
 ('f15','v290',40960,49152,'resolve matrix base store'),
 ('f15','v291',32,64,'resolve matrix row stride'),
 ('f16','v45',42000,53300,'topology unfinished flag read'),
 ('f16','v87',40960,49152,'topology matrix base load'),
 ('f16','v88',32,64,'topology matrix row stride'),
 ('f16','v111',42000,53300,'topology prerequisite finished flag read'),
 ('f16','v136',42000,53300,'topology finished flag store'),
 ('f16','v141',42112,53400,'topology order slot store'),
)
def sha(b):return hashlib.sha256(b).hexdigest()
def validate_layout():
 spans=sorted((a,b) for a,b in LAYOUT.values())
 assert all(0<=a<b<=65536 for a,b in spans)
 assert all(a[1]<=b[0] for a,b in zip(spans,spans[1:]))
 assert LAYOUT['object_rows'][1]-256==64*192 and LAYOUT['abi_records'][1]-16384==1024*32
 assert LAYOUT['dependencies'][1]-49152==64*64 and LAYOUT['finished'][1]-53300==64
 assert LAYOUT['order'][1]-53400==64*8 and 32+64*8<=576
 return LAYOUT
def high():
 text=previous.source();assert sha(text.encode())==HIGH_SHA
 for old,new,count in REPLACEMENTS:
  assert text.count(old)==count,(old,text.count(old),count)
  text=text.replace(old,new)
 assert len([n for n in ast.parse(text).body if isinstance(n,ast.FunctionDef)])==19
 return text
def source():
 raw=BASE.read_bytes();assert sha(raw)==BASE_SHA
 names=[n.name for n in ast.parse(previous.source()).body if isinstance(n,ast.FunctionDef)]
 assert names[:2]==['compile','within'] and names[10]=='object_records' and names[12]=='object_relocations' and names[15:17]==['resolve','topology']
 lm={(f,v):(a,b,why) for f,v,a,b,why in SITES};assert len(lm)==21
 f=None;seen=set();out=[]
 for line in raw.decode().splitlines(keepends=True):
  m=re.match(r'fn (f\d+)\(',line)
  if m:f=m[1]
  m=re.fullmatch(r'  (v\d+):u64 = const\(\) \{"value":(\d+)\}\n',line)
  if m and (f,m[1]) in lm:
   key=(f,m[1]);a,b,_=lm[key];assert key not in seen and int(m[2])==a
   line=line.replace('{"value":'+str(a)+'}','{"value":'+str(b)+'}');seen.add(key)
  out.append(line)
 assert seen==set(lm)
 wire=''.join(out).encode();assert len(wire.splitlines())==len(raw.splitlines())
 assert sum(x!=y for x,y in zip(wire.splitlines(),raw.splitlines()))==21
 validate_layout();high()
 return wire
def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
 assert __debug__;a.output.mkdir(exist_ok=False,parents=True)
 wire=source();h=high()
 (a.output/'prelink.hepta').write_bytes(wire);(a.output/'authoring-source.txt').write_text(h)
 report={'base_rendered_sha256':BASE_SHA,'base_high_level_sha256':HIGH_SHA,'new_rendered_sha256':sha(wire),'new_high_level_sha256':sha(h.encode()),'changed_SSA_constants':SITES,'high_level_exact_replacements':REPLACEMENTS,'function_count':19,'layout':LAYOUT,'scope':'ordinary neutral typed object metadata only','renderer_used':False,'old_16_24_32_unchanged':True}
 (a.output/'authoring-report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
 print(sha(wire))
if __name__=='__main__':main()
