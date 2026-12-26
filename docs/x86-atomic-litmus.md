# Locked operations on x86-64

The [HIA lane](../tests/fixtures/x86_atomic_litmus.hepta) emits two
locked CMPXCHG instruction sites. One or two operations are executed per
active lane. Only the compiled HIA object accesses test locations between
the two pthread barriers. Batch participants share an address pair for
each trial. Both words start at zero and occupy separate cache lines.

The [oracle](../tests/test_x86_atomic_litmus.py) enumerates all sequential
interleavings preserving each lane's program order. It checks each lane's
returned old values and both final memory words. Lowercase x and y perform
CAS(0,0), uppercase X and Y try CAS(0,1), and T tries CAS(0,lane+1) on x.
The test rejects a known forbidden outcome per program before comparing
native observations.

| Program | Active lanes | Schedules | Allowed outcomes |
| --- | --- | ---: | ---: |
| Message passing | XY, yx | 6 | 3 |
| Store buffering | Xy, Yx | 6 | 3 |
| Load buffering | xY, yX | 6 | 3 |
| Independent reads of independent writes | X, Y, xy, yx | 180 | 15 |
| Four writers | T, T, T, T | 24 | 4 |

```sh
python3 -I -S -B tests/test_x86_atomic_litmus.py --compiler "$K" --batches 4096
```

The [host run](../validation/x86-run-queue-20261226/litmus.json) recorded
1,048,576 trials per program. Observed outcome frequencies vary. No pass
condition requires every possible result to occur. This checks the locked
primitive used by the queue on x86-64. Ordinary accesses, MMIO ordering,
IRQ nesting, weakly ordered targets and Linux memory-model conformance need
separate evidence.
