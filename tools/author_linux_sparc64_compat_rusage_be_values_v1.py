#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Specialize existing copied rusage projection to raw BE low-word positions."""
import pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
def author(source):
 old='native_linux_compat_rusage_values_v1';new='native_linux_sparc64_compat_rusage_be_values_v1'
 body=source.split('\nfn '+old+'(',1)[1].split('\nend\n',1)[0]
 assert body.count('base:u64 = const() {"value":0}')==1
 body=body.replace('base:u64 = const() {"value":0}','base:u64 = const() {"value":4}')
 return 'hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf\nexports('+new+')\nfn '+new+'('+body+'\nend\n'
if __name__=='__main__':print(author((ROOT/'src/linux_rusage_compat_values_v1.hepta').read_text()),end='')
