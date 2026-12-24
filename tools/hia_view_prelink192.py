#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit opt-in neutral ordinary 192-object metadata profile."""
from pathlib import Path
import json,sys
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
from hia_link_scalar_support import load_gate as raw_load_gate,sha
from hia_link_views_support import gate_call_guarded
from author_hia_view_prelink192 import validate_layout,source
LOCK_PATH=ROOT/'compatibility/hia-view-prelink192-ordinary-lock.json';SOURCE=ROOT/'src/hia_view_prelink192.hepta'
def load_lock():
 lock=json.loads(LOCK_PATH.read_bytes());assert lock['schema']=='heptakernel.hia-view-prelink192-ordinary-lock.v1'
 assert lock['workspace_layout']==validate_layout()
 assert (lock['object_capacity'],lock['abi_record_capacity'],lock['output_bytes'],lock['workspace_bytes'],lock['maximum_input_bytes'],lock['maximum_object_bytes'])==(192,1024,1600,131072,16777216,1048576)
 assert lock['whole_linux_acceptance']=='HOLD' and not lock['production_changed'] and not lock['original_profile_locks_replaced']
 for p,h in lock['preserved_inputs'].items():assert sha((ROOT/p).read_bytes())==h,p
 assert sha(SOURCE.read_bytes())==lock['source_sha256'] and SOURCE.read_bytes()==source()
 return lock
def load_gate(directory,compiler):
 lock=load_lock();assert sha(Path(compiler).read_bytes())==lock['compiler_sha256']
 lib,f,r=raw_load_gate(Path(directory),SOURCE,Path(compiler))
 assert r['source_sha256']==lock['source_sha256'] and r['object_sha256']==lock['object_sha256'] and r['loaded_complete_text_sha256']==lock['text_sha256']
 assert load_lock()==lock
 return lib,f,dict(r,profile=lock['profile'],object_capacity=192,abi_record_capacity=1024,output_bytes=1600,workspace_bytes=131072,prior_profile_locks_unchanged=True)
def gate_call(function,raw):return gate_call_guarded(function,raw,output_size=1600,scratch_size=131072)
