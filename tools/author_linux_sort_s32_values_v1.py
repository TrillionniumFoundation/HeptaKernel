#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Derive an independently named ordinary fixed-width signed32 sort candidate."""
import argparse,hashlib
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
OLD=ROOT/"src/linux_sort_fixed64_v1.hepta"
NEW=ROOT/"src/linux_sort_s32_values_v1.hepta"
OLD_SHA="96f58fd6269119d6dc6d40e51ec913d4538f23506a4325e982764be69df8f371"

def replace(text,old,new,count):
    assert text.count(old)==count,(old,text.count(old),count)
    return text.replace(old,new)

def generate():
    raw=OLD.read_bytes();assert hashlib.sha256(raw).hexdigest()==OLD_SHA
    text=raw.decode();at=text.index("fn native_linux_sort_s64_v1(")
    text="hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports(native_linux_sort_s32_values_v1)\n"+text[at:]
    text=replace(text,"fn native_linux_sort_s64_v1(","fn native_linux_sort_s32_values_v1(",1)
    text=replace(text,'mask:u64 = const() {"value":9223372036854775808}','mask:u64 = const() {"value":2147483648}',1)
    text=replace(text,'p_capbytes:u64 = const() {"value":65536}','p_capbytes:u64 = const() {"value":32768}',1)
    text=replace(text,'p_8:u64 = const() {"value":8}','p_8:u64 = const() {"value":4}',1)
    text=replace(text,'eight:u64 = const() {"value":8}','eight:u64 = const() {"value":4}',2)
    text=replace(text,'s_8:u64 = const() {"value":8}','s_8:u64 = const() {"value":4}',1)
    text=replace(text,'g_8:u64 = const() {"value":8}','g_8:u64 = const() {"value":4}',1)
    text=replace(text,"read64","read32",3)
    # The byte-to-bit shift remains 8, not the element width.
    assert text.count('l_8:u64 = const() {"value":8}')==1
    return text.encode()

def main():
    p=argparse.ArgumentParser();p.add_argument("--check",action="store_true");a=p.parse_args();body=generate()
    if a.check:assert NEW.read_bytes()==body
    else:NEW.write_bytes(body)
    print(hashlib.sha256(body).hexdigest())
if __name__=="__main__":main()
