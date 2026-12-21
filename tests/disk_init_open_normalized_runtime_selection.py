#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit, process-exclusive normalized owner and frame-metadata selection.

Only provider slots and the candidate ABI path are selected. No verifier
function, historical source, caller body or historical receipt is replaced.
"""
from __future__ import annotations
from contextlib import contextmanager
from pathlib import Path
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Normalized runtime selection requires Python assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_hia_linux_vfs_dispatch as ordinary
import disk_init_usercopy_providers_build_support as owned
import vfs_open_syscall_support as frozen
import vfs_open_normalized_provider_support as normalized
import author_x86_vfs_open_normalized as author
import disk_init_open_normalized_frame_binding as frame_candidate
ACTIVE=False


def prepare():
    author.check()
    return frame_candidate.prepare()


def binding():
    return dict(schema='heptakernel.normalized-open-runtime-selection.v1',
        source=normalized.binding(),frame_provider_binding=frame_candidate.binding(),
        public_export='vfs_open_syscalls',ordinary_provider_slot='opening',
        owned_provider_slot='openat',
        ordinary_and_owned_select_identical_complete_source=True,
        caller_body_unchanged=True,caller_provider_metadata_rebound=True,
        source_file_replacement=False,validator_replacement=False,
        default_process_selection_unchanged=True,
        guest_execution_credit_transferred=False,
        inputs={str(p.relative_to(ROOT)):normalized.identity(p) for p in (
            Path(__file__).resolve(),Path(normalized.__file__).resolve(),
            Path(frame_candidate.__file__).resolve(),Path(author.__file__).resolve(),
            author.PREDECESSOR,author.SOURCE,author.ABI)})


def assert_selected():
    assert ordinary.PROVIDERS['opening']==(normalized,'vfs_open_syscalls')
    assert owned.open_owner is normalized and owned.OPEN_SOURCES['openat']==normalized.SOURCE


@contextmanager
def selected():
    global ACTIVE
    assert not ACTIVE, 'selection requires an exclusive, non-nested process context'
    expected=binding()
    previous=(ordinary.PROVIDERS['opening'],owned.open_owner,owned.OPEN_SOURCES['openat'])
    assert previous==((frozen,'vfs_open_syscalls'),frozen,frozen.SOURCE)
    with frame_candidate.selected():
        ordinary.PROVIDERS['opening']=(normalized,'vfs_open_syscalls')
        owned.open_owner=normalized
        owned.OPEN_SOURCES['openat']=normalized.SOURCE
        ACTIVE=True
        try:
            assert_selected()
            yield expected
        finally:
            try:assert_selected()
            finally:
                ordinary.PROVIDERS['opening'],owned.open_owner,owned.OPEN_SOURCES['openat']=previous
                ACTIVE=False
    assert binding()==expected
    assert ordinary.PROVIDERS['opening']==previous[0]
    assert owned.open_owner is frozen and owned.OPEN_SOURCES['openat']==frozen.SOURCE
