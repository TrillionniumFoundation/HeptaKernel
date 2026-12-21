# Exact released-source materialization controls

The new `tools/materialize_released_source.py` reconstructs only the source closure declared by an explicitly pinned release commit, source map and separate release lock. It verifies original Git blobs, file modes, current checkout cleanliness, complete saved output inventories and a full reread. It never substitutes historical sources into the active runtime checkout.

A fresh operator-host execution on 2026-12-21 passed 3 positive controls and 20 explicit refusal controls. The complete report is retained in `report.json`; durable execution was `1a2993c028e-d253-4359`. These are source-materialization checks and grant no compiler, native-subject, guest or full-Linux execution credit.

Run from the repository root with a new output directory:

```sh
python3 -I -S -B tests/test_materialize_released_source.py --output build/released-source-controls
```

The temporary repository created by the test includes actual Git objects and executable modes. Rejections cover incorrect commit/map/lock identities, unsafe or noncanonical paths, symbolic links, duplicate JSON keys, dirty source, unbound lock, saved-byte/mode/inventory drift, fabricated calls, Boolean counters, substituted roots and omitted source records. Each altered test fixture is restored and the complete positive materialization is reverified at the end.
