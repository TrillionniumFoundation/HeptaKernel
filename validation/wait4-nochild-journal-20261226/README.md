# Actual wait4 prediction-journal readback

Source repair: `3df2ca643dc08356fdeb9d6f618336c9a7ddeb9b`.

The retained December 22 wait4 attempt stopped with
`Actual physical dump inventory differs`. Its first QEMU machine had exited
zero, but the original observer emitted four loader snapshots before polling
the live user program. The wait4 journal validator accounted only for the
twelve final machine snapshots. It therefore rejected the complete sixteen
read-only memory-dump commands. The original failed campaign remains failed.

The repair binds the four additional snapshots to the unchanged
`predict_live_user_pages` producer: exact addresses from the image's bound
symbol table, lengths, output paths, byte receipts, order, consecutive request
IDs, and successful replies. It reruns the original independent allocator
model and requires agreement with the stopped-machine page prediction. The
complete final dump inventory and existing QMP command restrictions remain
enforced. Six source controls also reject missing, reordered, duplicated,
interleaved or extra requests, altered ranges/bytes/model results, and missing
or changed replies.

## Retained execution readback

The new validator was executed against the original failed attempt's actual
QMP journal and four captured loader inputs. It completed with
`PASS_JOURNAL_ONLY`:

| Observation | Result |
| --- | ---: |
| Original prediction dumps | 4 |
| Original final machine dumps | 12 |
| Complete QMP requests / replies | 35 / 35 |
| Independently reproduced physical pages | 6 |
| New guest boots | 0 |
| Whole image requalified | false |
| Whole guest campaign qualified | false |

The six reproduced physical addresses are 12587008, 12591104, 12595200,
12599296, 12603392, and 12607488. This is a replay of recorded observations;
it grants no new native execution or guest credit. The original 41-case
campaign was not completed by this readback. A fresh frozen554 build and new
guest campaign have separate receipts and requirements.

## Files

`receipt.json` retains the new journal-only result and identities of the
current validator, original predictor, failed campaign, machine, QMP journal,
and prediction inputs. Its SHA256 is
`0babfb691fcad9a981b9444a5a15a069b53b347f70f12de03943f86d31fd835e`.

`journal-evidence.tar.gz` contains twelve members: the manifest, new readback,
original failed campaign report, machine report, QMP journal, CPU/PIC replies,
and all original prediction receipts and bytes. Its 631746 bytes have SHA256
`ded084808f2da57262319b14e0c026b73c17fe53fda6fa8d59be6d4aa2143fab`.
Every archived member was read back byte for byte. `manifest.json` maps each
archive member to its original canonical path, size, and SHA256; no receipt
paths were rewritten. This compact bundle does not supply or qualify the
original complete kernel image and compiler environment.
