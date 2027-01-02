#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Ordinary file and JSON contracts for saved prepared-heap observations.

This module imports only the Python standard library. It runs no guest,
compiler, subject native library or external command.
"""
from __future__ import annotations
import hashlib,json,math,os,stat
from pathlib import Path

def _require(condition,message):
    if not condition:raise AssertionError(message)

def debug_log_path(report_output,case_name):
    root=Path(report_output)
    _require(root.is_absolute() and '..' not in root.parts,'absolute campaign output required')
    _require(type(case_name) is str and case_name not in ('','.','..')
        and '/' not in case_name and '\\' not in case_name,'single case name required')
    case=root/case_name
    _require(root.is_dir() and not root.is_symlink(),'campaign output must be a real directory')
    _require(case.is_dir() and not case.is_symlink(),'case output must be a real directory')
    return case/'debug.log'

def _regular_bytes(path):
    path=Path(path)
    before=path.lstat()
    _require(stat.S_ISREG(before.st_mode),'regular debug log required')
    descriptor=os.open(path,os.O_RDONLY|getattr(os,'O_NOFOLLOW',0))
    with os.fdopen(descriptor,'rb') as stream:
        opened=os.fstat(stream.fileno())
        _require(stat.S_ISREG(opened.st_mode) and
            (opened.st_dev,opened.st_ino)==(before.st_dev,before.st_ino),
            'debug log identity changed while opening')
        raw=stream.read();after=os.fstat(stream.fileno())
    fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns')
    _require(tuple(getattr(opened,k) for k in fields)==tuple(getattr(after,k) for k in fields)
        and len(raw)==after.st_size,'debug log changed while reading')
    return raw

def _identity(path,raw):
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def capture_debug_log(report_output,case_name):
    """Record bytes only from campaign-output/case-name/debug.log."""
    source=debug_log_path(report_output,case_name)
    return _identity(source,_regular_bytes(source))

def prepare_debug_log(receipt,report_output,case_name,destination):
    """Verify the anchored source and preserve its exact bytes in a replay dir.

    The source location never depends on a dump path. Existing destination bytes
    are only accepted if identical; this function never overwrites them.
    """
    source=debug_log_path(report_output,case_name)
    _require(type(receipt) is dict and set(receipt)=={'path','bytes','sha256'},
        'complete debug log identity required')
    _require(receipt['path']==str(source),'debug log source differs from campaign anchor')
    _require(type(receipt['bytes']) is int and receipt['bytes']>=0,'integer log size required')
    _require(type(receipt['sha256']) is str and len(receipt['sha256'])==64
        and all(c in '0123456789abcdef' for c in receipt['sha256']),'SHA256 identity required')
    raw=_regular_bytes(source);actual=_identity(source,raw)
    _require(actual==receipt,'debug log bytes differ from captured identity')
    destination=Path(destination)
    _require(destination.is_absolute() and destination.is_dir() and not destination.is_symlink(),
        'real absolute observation directory required')
    target=destination/'debug.log'
    if target==source:return actual
    if os.path.lexists(target):
        _require(_regular_bytes(target)==raw,'existing observation log differs from source')
    else:
        with target.open('xb') as stream:stream.write(raw)
        _require(_regular_bytes(target)==raw,'copied observation log differs from source')
    return actual

def normalize_json(value):
    """Normalize tuple/list and integer dictionary keys without discarding data.

    Integer and string keys that would become the same JSON key are refused.
    Unsupported key/value types, cycles and non-finite numbers are refused.
    """
    active=set()
    def visit(item):
        if item is None or type(item) in (bool,int,str):return item
        if type(item) is float:
            if not math.isfinite(item):raise ValueError('non-finite JSON number')
            return item
        if type(item) not in (dict,list,tuple):raise TypeError('unsupported JSON value type: '+type(item).__name__)
        marker=id(item)
        if marker in active:raise ValueError('cyclic JSON value')
        active.add(marker)
        try:
            if type(item) in (list,tuple):return [visit(child) for child in item]
            result={}
            for key,child in item.items():
                if type(key) is str:rendered=key
                elif type(key) is int:rendered=str(key)
                else:raise TypeError('JSON dictionary key must be a string or integer')
                if rendered in result:raise ValueError('JSON key collision: '+repr(rendered))
                result[rendered]=visit(child)
            return result
        finally:active.remove(marker)
    return visit(value)

def canonical_json(value):
    """Comparable serialization; preserves bool/int/float distinctions."""
    return json.dumps(normalize_json(value),sort_keys=True,separators=(',',':'),
        ensure_ascii=True,allow_nan=False)
