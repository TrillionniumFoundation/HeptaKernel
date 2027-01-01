# Runtime108 control-source closure

The three original runtime108 full-width status controls captured 630 source
files. Every captured content is present in the qualified 617 + 82 + 17
consumer union (716 distinct paths).

| Source group | Captured files |
| --- | ---: |
| Original runtime105 source set | 580 |
| New composition sources from the 82-file overlay | 31 |
| Earlier consumers from the same overlay | 7 |
| The explicit 17-consumer staging set | 12 |

Captured original and saved copies match in complete bytes, mode and SHA256.
The original runtime105 receipts record bytes and SHA256 but do not record
modes. For 446 original-set files the historical captured mode differs from
the restored-checkout mode. Each difference is retained; historical mode
equality is not inferred.

The first audit incorrectly required restored modes to equal all historical
captured modes and reported FAIL. Its complete report and evidence remain
in the archive. The corrected audit checks the fields each source manifest
actually recorded and separately verifies complete captured/saved modes.

The archive retains 1,892 original members and 45,948,945 uncompressed bytes:
the restored 617-file set, both 630-file captured source copies, four complete
source reports, and both audit attempts with their original command records.
Independent AI-host and desktop-root portable readers returned PASS.
The readback performs no compilation, native-subject call or new guest.

Recheck this directory with assertions enabled and a new output path:

    python3 -I -S -B verify-control-source-closure-originals.py --archive control-source-closure-originals.tar.xz --index control-source-closure-originals.index.json --output /absolute/new/control-source-readback.json

The original three controls remain part of the existing 31-guest runtime108
qualification. This closure audit adds no guest executions and changes
neither a runtime default nor full Linux acceptance.
