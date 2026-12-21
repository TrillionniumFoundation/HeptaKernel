#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind historical derivation data separately from the current live builders.
Historical Python fixtures are only read as bytes; they are never executed.
"""
from __future__ import annotations
import hashlib,re,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit("Workspace provenance requires assertions")
DISK_PATH="tests/disk_init_memory_build_support.py"
WORKSPACE_PATH="tests/default_task_workspace_memory_build_support.py"
DISK_FIXTURE="tests/fixtures/disk_init_memory_builder_4b322c08.py.txt"
WORKSPACE_FIXTURE="tests/fixtures/workspace_memory_builder_f7825f24.py.txt"
HISTORICAL_DISK={"bytes":59089,"sha256":"1676b89f19001085cf9abe263b3fb58a61d7d3327fb37d9a5159e91b1b1f64a3","git_blob_sha1":"4b322c08a730072ba81222060b28b2515a7eab1d"}
CURRENT_DISK={"bytes":60423,"sha256":"7a15aa5c32861d123f9a352e24a793c947cf6c32daad1e221b1d008dc4c08afc","git_blob_sha1":"0d6197700d704fe89a9fee257733a468dd6c6c6c"}
HISTORICAL_WORKSPACE={"bytes":67684,"sha256":"43189778ac4d48cea7ac2e7cca4be2187935f3d3025d98b6510f13f8df1deea7","git_blob_sha1":"f7825f24f78c49a2a6a1af2acde5904daab17159"}
CURRENT_WORKSPACE={'bytes': 68271, 'sha256': '5fda48a82177d31e222dc5dcd755e4a08e0365d72764381eb29a11f49c6ac9a6', 'git_blob_sha1': 'a5c4ce88fd6b753fac21a8b1a8c3e04312696a4f'}
ADAPTATION=dict(bytes=526,sha256="b3302ad1fef5908a60b7a7d9d4091241d4341e4cedb5d976346c24907afb52b7",git_blob_sha1="b73bc67d7d19f7a1d6c6c18670858ffa2852b03b")
PRESERVED_FUNCTIONS=("function_bytes","python_function_bytes","bytes_identity","source_row",
 "inspect_object","text_bindings","snapshot_sources","verify_sources","output_files",
 "verify_outputs","verify_environment","static_report","verify_scope","verify_compiles",
 "bind_graph","verify_graph","compile_source","admit_and_link_static","measure_stack","adapted_source")
def bytes_identity(raw):
 return dict(bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest(),
  git_blob_sha1=hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest())
def function_bytes(raw,name):
 matches=list(re.finditer(rb"(?m)^def "+re.escape(name.encode())+rb"\(",raw))
 assert len(matches)==1,name
 start=matches[0].start();end=raw.find(b"\ndef ",start+1)
 return raw[start:len(raw) if end<0 else end].rstrip()
def source_paths(root):
 root=Path(root).resolve()
 return {Path(__file__).resolve(),root/DISK_PATH,root/WORKSPACE_PATH,root/DISK_FIXTURE,root/WORKSPACE_FIXTURE}
def checked(root,name,expected):
 path=root/name
 assert path.is_file() and not path.is_symlink() and path.resolve()==path
 raw=path.read_bytes()
 assert bytes_identity(raw)==expected,(name,bytes_identity(raw),expected)
 return raw,dict(path=str(path),**expected)
def binding(root,*,live_memory_builder,live_workspace_builder):
 root=Path(root).resolve()
 assert Path(live_memory_builder).resolve()==root/DISK_PATH
 assert Path(live_workspace_builder).resolve()==root/WORKSPACE_PATH
 hd,old_disk=checked(root,DISK_FIXTURE,HISTORICAL_DISK)
 cd,new_disk=checked(root,DISK_PATH,CURRENT_DISK)
 hw,old_workspace=checked(root,WORKSPACE_FIXTURE,HISTORICAL_WORKSPACE)
 cw,new_workspace=checked(root,WORKSPACE_PATH,CURRENT_WORKSPACE)
 adapters=[function_bytes(raw,"adapted_source") for raw in (hd,cd,hw,cw)]
 assert all(raw==adapters[0] and bytes_identity(raw)==ADAPTATION for raw in adapters)
 preserved=[]
 for name in PRESERVED_FUNCTIONS:
  before=function_bytes(hw,name);after=function_bytes(cw,name)
  assert before==after,name
  preserved.append(dict(function=name,identity=bytes_identity(before),whole_body_byte_identical=True))
 for name,expected in ((DISK_FIXTURE,HISTORICAL_DISK),(DISK_PATH,CURRENT_DISK),(WORKSPACE_FIXTURE,HISTORICAL_WORKSPACE),(WORKSPACE_PATH,CURRENT_WORKSPACE)):
  checked(root,name,expected)
 return dict(schema="heptakernel.workspace-builder-source-basis.v1",source_root=str(root),
  historical_disk_builder=dict(declared_source_path=DISK_PATH,ref="4ae54efdf34ccb95401f1f1810d31331fe3efb00",fixture=old_disk),
  historical_workspace_builder=dict(declared_source_path=WORKSPACE_PATH,fixture=old_workspace),
  current_disk_builder=new_disk,current_workspace_builder=new_workspace,
  original_adaptation_function=ADAPTATION,preserved_workspace_builder_functions=preserved,
  historical_fixtures_executed=False,historical_qualification_carried_forward=False,
  current_builder_sources_reread=True,subject_entry_calls=0,guest_executions=0)
def basis_row(row,provenance,*,workspace):
 name=WORKSPACE_PATH if workspace else DISK_PATH
 expected=HISTORICAL_WORKSPACE if workspace else HISTORICAL_DISK
 assert set(row) in ({"path","bytes","sha256","git_blob_sha1"},{"path","bytes","sha256","git_blob_sha1","ref"})
 assert row["path"]==name
 assert {key:row[key] for key in expected}==expected
 if "ref" in row:assert not workspace and row["ref"]=="4ae54efdf34ccb95401f1f1810d31331fe3efb00"
 value=provenance["historical_workspace_builder" if workspace else "historical_disk_builder"]
 assert value["declared_source_path"]==name
 fixture=value["fixture"]
 assert Path(fixture["path"])==Path(provenance["source_root"])/(WORKSPACE_FIXTURE if workspace else DISK_FIXTURE)
 assert bytes_identity(Path(fixture["path"]).read_bytes())==expected
 assert {key:fixture[key] for key in expected}==expected
 return dict(fixture)
