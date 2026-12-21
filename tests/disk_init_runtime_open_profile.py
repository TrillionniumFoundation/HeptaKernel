#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Select an independent open model without changing retained oracle globals.

Existing consumer plans, memory simulation, allocation checks and whole-root
comparisons are retained. Only the open semantics are selected explicitly, by
the same context which binds both native graphs and the frame metadata.
"""
from __future__ import annotations
from pathlib import Path
import sys
from types import FunctionType
if sys.flags.optimize or not __debug__:
    raise SystemExit('Runtime open model selection requires Python assertions')
import disk_init_owned_open_runtime_support as retained
import disk_init_open_normalized_runtime_support as normalized
import disk_init_open_normalized_runtime_selection as selection
_original_expected_open=retained.expected_open
_normalized_memory=FunctionType(retained.expected.__code__,
    dict(vars(retained),expected_open=normalized.expected_open),
    'selected_complete_memory_expected')


def selected():
    if selection.ACTIVE:
        selection.assert_selected()
        assert selection.frame_candidate.frame.ABI==selection.frame_candidate.ABI
        assert selection.frame_candidate.frame.author.PROVIDERS['vfs_open_syscalls']==selection.frame_candidate.NEW_NAME
        return True
    assert selection.ordinary.PROVIDERS['opening']==(selection.frozen,'vfs_open_syscalls')
    assert selection.owned.open_owner is selection.frozen
    assert selection.owned.OPEN_SOURCES['openat']==selection.frozen.SOURCE
    assert selection.frame_candidate.frame.ABI==selection.frame_candidate.ORIGINAL_ABI
    assert selection.frame_candidate.frame.author.PROVIDERS['vfs_open_syscalls']==selection.frame_candidate.OLD_NAME
    return False


def binding():
    active=selected()
    normalized.memory_oracle_binding()
    assert retained.expected_open is _original_expected_open
    return dict(schema='heptakernel.runtime-open-model-selection.v1',
        profile='normalized-open' if active else 'frozen-open',
        retained_complete_memory_oracle=normalized.memory_oracle_binding(),
        retained_plans_unchanged=True,retained_module_globals_unchanged=True,
        original_native_open_owner_objects_reused=not active,
        oracle=selection.normalized.identity(Path(normalized.__file__).resolve()) if active
            else selection.normalized.identity(Path(retained.__file__).resolve()),
        flag_profile=normalized.FLAG_PROFILE if active else None,
        selected_source=selection.normalized.identity(selection.normalized.SOURCE if active else selection.frozen.SOURCE),
        guest_execution_credit_transferred=False)


def expected_open(q,user,state):
    return (normalized.expected_open if selected() else retained.expected_open)(q,user,state)


def expected(fixture,initial,claimed):
    normalized.memory_oracle_binding()
    assert retained.expected_open is _original_expected_open
    # Retain old workload labels and all old postconditions. The normalized
    # candidate's different workload remains a separate qualification.
    return (_normalized_memory if selected() else retained.expected)(fixture,initial,claimed)


def __getattr__(name):
    return getattr(retained,name)
