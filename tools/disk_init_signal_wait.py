# SPDX-License-Identifier: GPL-2.0-only
"""Coalesce blocked standard signals sent to this task and consume them synchronously."""
from pathlib import Path
import disk_init_sigmask as masks
from build_disk_init_credential_queries import compile_bridge, digest, require

SOURCE = Path(__file__).resolve().parents[1] / "src/disk_init_signal_wait.inc.hepta"


def compose():
    data = masks.compose()
    require(digest(data) == "21fd7acb4ae2ad9c5b41c006be72ca3de96eeb8fd4ecffd14fd7e9d33409f7ae",
            "mask source drift")
    route = b"  ret(any)\nend\nfn signal_control("
    dispatch = b"  branch ready dispatch(page,state,n,a,b,c,d,blocked,visible) corrupt()\n"
    require(data.count(route) == data.count(dispatch) == 1, "signal anchors changed")
    add, enter, functions = SOURCE.read_bytes().split(b"\n\n")
    return data.replace(route, add + b"\nend\nfn signal_control(").replace(dispatch, enter + b"\n") + functions


def compile_signal(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(masks.compile_signal(compiler)) ==
            "11367c44daa8e6d88facb270d246be949730c77250d7fc3a4058103e3ebd56ea",
            "mask provider drift")
    return compile_bridge(compiler, compose())
