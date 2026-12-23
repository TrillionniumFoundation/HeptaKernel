# SPDX-License-Identifier: GPL-2.0-only
"""Deterministic supplied-profile corpus; no model or interpreter is executed here."""
from __future__ import annotations
from dataclasses import dataclass

U64_MASK=(1<<64)-1
U32_MASK=(1<<32)-1
ENTRY="native_linux_nsecs_to_jiffies64_hz_v1"
ALIAS="native_linux_nsecs_to_jiffies_hz_v1"
EXPORTS=(ENTRY,ALIAS)

@dataclass(frozen=True)
class Case:
    name:str
    function:str
    raw_ns:int
    raw_hz:int
    output_length:int=8

def cases():
    rows=[]
    values=(0,1,511,512,999999,1000000,999999999,1000000000,1000000001,
            U32_MASK,1<<32,U64_MASK//9,U64_MASK//9+1,(1<<54)-1,1<<54,
            (1<<54)+1,(1<<63)-1,1<<63,U64_MASK)
    profiles=(12,13,17,24,60,72,90,100,120,128,144,180,200,250,256,300,
              500,512,600,900,1000,1024,1536,2048,2500,2560,3072,4096,6144,
              8192,10000,12287)
    for function in EXPORTS:
        for hz in profiles:
            for i,n in enumerate(values):
                rows.append(Case(f"grid/{function}/{hz}/{i}",function,n,hz))
    for hz in range(12,12288):
        rows.append(Case(f"all-profiles/{hz}",ENTRY,1000000000,hz))
    for function in EXPORTS:
        for hz in range(512,12288,512):
            if 1000000000 % hz==0:
                continue
            pivot=U64_MASK//hz
            for delta in (-1,0,1,2):
                rows.append(Case(f"multiply-first/{function}/{hz}/{delta}",
                                 function,pivot+delta,hz))
        for hz in (13,17,60,300,12287):
            for delta in (-1,0,1,2):
                rows.append(Case(f"nine-wrap/{function}/{hz}/{delta}",
                                 function,U64_MASK//9+delta,hz))
        for hz in (12,17,300,512,1024,12287):
            for upper in (1,U32_MASK):
                rows.append(Case(f"profile-alias/{function}/{hz}/{upper}",
                                 function,U64_MASK,(upper<<32)|hz))
        for i,hz in enumerate((0,1,11,12288,65535,U32_MASK,1<<32,
                               (1<<32)+11,(1<<32)+12288,U64_MASK)):
            rows.append(Case(f"invalid-profile/{function}/{i}",function,U64_MASK,hz))
        for length in (0,1,2,7,9,15,16,17,31,64):
            for hz in (0,1000,U64_MASK):
                rows.append(Case(f"shape-first/{function}/{length}/{hz}",
                                 function,U64_MASK,hz,length))
    seed=0x35F29C61D84A07B3
    for i in range(1024):
        seed=(seed*6364136223846793005+1442695040888963407)&U64_MASK
        n=seed
        seed=(seed*6364136223846793005+1442695040888963407)&U64_MASK
        hz=12+(seed%12276)
        rows.append(Case(f"seeded/{i}",EXPORTS[i&1],n,hz))
    assert len({r.name for r in rows})==len(rows)
    return tuple(rows)
