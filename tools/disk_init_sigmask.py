# SPDX-License-Identifier: GPL-2.0-only
"""Layer the signal state of one init task on the flock provider."""
from pathlib import Path
import build_disk_init_flock as flock
from build_disk_init_credential_queries import compile_bridge, digest, require

SOURCE = Path(__file__).resolve().parents[1] / "src/disk_init_sigmask.inc.hepta"


def compose():
    data = flock.compose_flock()
    require(digest(data) == "25c77279bd941bdde04882cceca5bdd329c95f39c22ca724c8bc17e2b8113597",
            "flock source drift")
    route, tail = SOURCE.read_bytes().split(b"fn signal_route(")
    select = b"  branch ts_selected task_process("
    capture = b"  branch tc_captured task_run("
    anchor = b"block task_run("
    require(all(data.count(x) == 1 for x in (select, capture, anchor)), "unexpected task capture path")
    data = data.replace(select, b'  ts_signal:bool = call(ts_nr) {"function":"signal_route"}\n'
                        b'  ts_any:bool = bool.or(ts_selected,ts_signal)\n'
                        b'  branch ts_any task_process(')
    data = data.replace(capture, b"  branch tc_captured signal_select(")
    return data.replace(anchor, route + anchor) + b"fn signal_route(" + tail


def compile_signal(compiler):
    compiler = compiler.resolve(strict=True)
    require(digest(flock.compile_flock(compiler)) ==
            "f1d1bbe6aa31a8f8d146c9cfcf64ef623f786225121163a11b895f1c9c819019",
            "flock object drift")
    return compile_bridge(compiler, compose())
