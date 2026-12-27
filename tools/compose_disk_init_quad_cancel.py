# SPDX-License-Identifier: GPL-2.0-only
"""Retire a group before the two waiting users have resumed."""
from pathlib import Path

from compose_disk_init_trio_timeout import change

SRC = Path(__file__).resolve().parents[1]/'src'


def compose(program):
    # Admission still passes through f97 and f102. The owner, both wait
    # records, saved frames and outstanding mask are checked there.
    program = change(program, b'f103', [
        (b'  open:bool = bool.or(empty,permitted)',
         b'''  regular:bool = bool.or(empty,permitted)
  queue_turn:bool = call(queue,n) {"function":"f111"}
  cancel:bool = bool.and(ending,queue_turn)
  open:bool = bool.or(regular,cancel)'''),
    ])
    # In the one cooperative queue round there is no weighted slice
    # between the first wait and the cancelling member's identity query.
    program = change(program, b'f78', [
        (b'  elapsed:u64 = int.add.wrap(paid,missing)',
         b'''  scheduled:u64 = int.add.wrap(paid,missing)
  queue_turn:bool = call(base,index) {"function":"f111"}
  elapsed:u64 = select(queue_turn,z,scheduled)'''),
    ])
    # f80 already clears WAIT and sets EXIT in the same transition.
    # Publish the cancellation only after all four slots are terminal.
    program = change(program, b'f79', [
        (b'  _ = call(root,result_at,resolution) {"function":"store64"}',
         b'''  result:u64 = call(root,resolution) {"function":"f112"}
  _ = call(root,result_at,result) {"function":"store64"}'''),
    ])
    return program + (SRC/'disk_init_quad_cancel_v1.inc.hepta').read_bytes()
