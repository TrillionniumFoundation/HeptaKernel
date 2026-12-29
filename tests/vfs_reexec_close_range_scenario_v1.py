# SPDX-License-Identifier: GPL-2.0-only
"""Independent range-CLOEXEC transitions across actual alpha/beta/alpha exec."""
import guest_file_exec_scenario as initial
from vfs_close_range_support import model_range

BAD_ARGV = 0x5fffff


def row(kind, nr, a=0, b=0, c=0, d=0, result=0, payload=b''):
    return kind, nr, a, b, c, d, result, payload


def parent_first(child, refusal=False):
    calls = [
        row('seek', 8, 2, 0, 1, result=2),
        row('pwrite', 18, 2, 0x600000, len(child), 0, len(child), child),
        row('truncate', 77, 2, len(child)),
        row('close', 3, 2),
        row('open', 257, -100, initial.PATH, result=0),
        row('dup', 32, 0, result=1),
        row('dup', 32, 0, result=2),
        row('range', 436, 0, 1, 4),
        row('fcntl', 72, 0, 1, result=1),
        row('fcntl', 72, 1, 1, result=1),
        row('fcntl', 72, 2, 1),
        row('seek', 8, 0, 5, result=5),
        row('seek', 8, 2, 0, 1, result=5),
        row('exec', 59, initial.BETA, BAD_ARGV, result=-14),
        row('fcntl', 72, 0, 1, result=1),
        row('fcntl', 72, 1, 1, result=1),
        row('seek', 8, 2, 0, 1, result=5),
    ]
    if refusal:
        calls.extend((
            row('exec', 59, initial.BETA, initial.ARGV, result=-5),
            row('fcntl', 72, 0, 1, result=1),
            row('seek', 8, 2, 0, 1, result=5),
        ))
    return calls + [row('exec', 59, initial.BETA, initial.ARGV)]


def child_calls(refusal=False):
    calls = [
        row('fcntl', 72, 0, 1, result=-9),
        row('fcntl', 72, 1, 1, result=-9),
        row('seek', 8, 2, 0, 1, result=5),
        row('open', 257, -100, initial.PATH),
        row('fcntl', 72, 0, 1),
        row('dup', 32, 0, result=1),
        row('range', 436, 0, 0, 4),
        row('seek', 8, 0, 7, result=7),
        row('seek', 8, 1, 0, 1, result=7),
        row('exec', 59, initial.PATH, BAD_ARGV, result=-14),
        row('fcntl', 72, 0, 1, result=1),
        row('fcntl', 72, 1, 1),
    ]
    if refusal:
        calls.extend((
            row('exec', 59, initial.PATH, initial.ARGV, result=-5),
            row('fcntl', 72, 0, 1, result=1),
            row('seek', 8, 1, 0, 1, result=7),
        ))
    return calls + [row('exec', 59, initial.PATH, initial.ARGV)]


def parent_final():
    return [
        row('fcntl', 72, 0, 1, result=-9),
        row('fcntl', 72, 1, 1),
        row('seek', 8, 1, 0, 1, result=7),
        row('seek', 8, 2, 0, 1, result=5),
        row('seek', 8, 4, 0, 1, result=3),
        row('open', 257, -100, initial.BETA),
        row('fcntl', 72, 0, 1),
        row('range', 436, 0, 0, 0),
        row('dup', 32, 1),
        row('fcntl', 72, 0, 1),
        row('seek', 8, 0, 11, result=11),
        row('seek', 8, 1, 0, 1, result=11),
        row('exit', 60),
    ]


def advance(model, case):
    if case[0] == 'range':
        result, changed = model_range(model, *case[2:5])
        assert result == case[6]
        return changed
    initial.advance(model, case)
    return model


def history(parent, child, refusal=0):
    model, generation, active = initial.Model(), 1, 0
    trace = (initial.prefix(parent) + [row('exec', 59, initial.PATH, initial.ARGV)] +
             parent_first(child, refusal == 2) + child_calls(refusal == 3) + parent_final())
    records = []
    for call in trace:
        before = initial.encode(model, generation, active)
        if call[0] == 'exec' and call[6] == 0:
            initial.close_exec(model)
            generation += 1
            active = 2 if call[2] == initial.BETA else 1
        else:
            model = advance(model, call)
        after = initial.encode(model, generation, active)
        if call[0] == 'exec' and call[6] < 0:
            assert before == after
        records.append(dict(case=call, before=before, after=after))
    assert generation == 4 and active == 1
    assert len(records) == (68 if not refusal else 71)
    assert model.fds[0][1] == model.fds[1][1] != model.fds[2][1]
    assert model.ofds[model.fds[1][1]][2] == 11
    assert model.ofds[model.fds[2][1]][2] == 5
    assert not any(fd[2] for fd in model.fds)
    return records


def expected_state(parent, child, refusal=0):
    records = history(parent, child, refusal)
    return records[-1]['after'], [item['case'] for item in records]
