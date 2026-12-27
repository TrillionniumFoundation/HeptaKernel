# HIA loader page claim

Add `--loader-claim` to an existing `--pages-compiler` Load-call build. The loader claim is a private HIA predicate on the 32 words starting at offset 64 of the 320-byte request. Only the selected payload changes. The original view provider and its alias-retirement predecessor are rebuilt first.

The coordinator reads the header, arena count, allocation accounting and virtual layout, six page frames, arena indices and reserved fields. It keeps the original read order and evaluates every group even after a failed condition. The checks require aligned physical pages, pairwise distinct frame addresses, allocation count conservation and valid arena indices. Code outside the predicate and four sibling checks is verified against the original 22 function bodies with direct calls resolved.

```sh
python3 -I -S -B tests/test_disk_init_loader_claim.py \
    --build "$LOADCALL_BUILD" --compiler "$KERNEL_COMPILER"
```

The host test exports only the read-only predicate with its ordinary memory helpers. Each native helper must match the corresponding deployed guest body. The test checks every single-bit change in a valid claim, all 15 pairs of colliding frames, randomized valid layouts and out-of-range values. The independent model accepts 355 and refuses 4013 inputs. Both predecessor and selected HIA predicates run for all 4368 cases.

The 3600-byte validation frame becomes an 848-byte coordinator and four sibling frames of 1040, 1456, 1504 and 1312 bytes. The static loader bound drops from 11160 to 10008 bytes. With the sector transfer option, the boot bound drops from 13680 to 13376 bytes and the required stack is 44224 bytes. The guest trace follows 14 additional private call and return points including the boolean values and the enclosing provider status. Existing checks still require all five retired mappings and both CR3 receipts. Full Linux acceptance remains on hold.
