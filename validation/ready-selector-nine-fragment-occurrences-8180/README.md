# Exact selector fragment in nine saved objects

This new read-only observation found the same complete 1,998-byte fragment exactly once in each of the nine frozen `output-1` objects. The original data method ran once, with terminal `68f743`, exit 0 and empty stderr. All nine whole objects and the fixed original campaign report were read back unchanged. No compiler, old project method, disassembler, object loader, native target or guest was invoked.

The inputs contain 476,296 object bytes and 470,438 whole `.text` bytes. The reference is the existing stack object's `.text[70373:72371]`: Git content identity `9dd92c21f4cf0c11ec2b83274b4789dd39b533d6`, SHA-256 `a1249f61b79a4ce9dff8d6b18aa165ec79a014d0f0354d2187e52361679f6bd1`. The method locates each unique bounded ELF `.text` section, checks the whole object identity against the fixed original report, and enumerates every match, including overlapping matches. It does not search an object prefix or stop after the first match.

| Object | Whole object bytes | Whole text bytes | Fragment text offset | Observation |
| --- | ---: | ---: | ---: | --- |
| dispatch_compose | 66248 | 65599 | 63502 | UNIQUE |
| dispatch_failstop | 69192 | 68541 | 66444 | UNIQUE |
| frame_content | 73656 | 73008 | 70911 | UNIQUE |
| idle_compensation | 7808 | 7158 | 5071 | UNIQUE |
| reserved_compensation | 12280 | 11626 | 9529 | UNIQUE |
| restore_select | 72256 | 71602 | 69505 | UNIQUE |
| rollback_compose | 33224 | 32570 | 30473 | UNIQUE |
| stack_bounded_dispatch | 73120 | 72470 | 70373 | UNIQUE |
| terminal_dispatch | 68512 | 67864 | 65767 | UNIQUE |

All `.text` file offsets are 64; add 64 to obtain the recorded object-file offset. The complete result retains each whole object and whole text SHA-256/Git identity and every occurrence.

This is a byte occurrence observation. It does not prove that a match begins at a function entry or instruction boundary, that callers target it, that its enclosing source function is the intended helper, or that a loaded mapping has this layout. Those joins remain separate. Subject to those joins and the same entry/memory preconditions, a future proof for the exact fragment may be reused; substring equality alone does not establish source-to-machine semantics or runtime qualification.

The original campaign is bound by complete report `f449e73160bef2534e1fdb025e6e75f2cace8a4c`. The new method source, original terminal, result, stdout and stderr are preserved here. The already published full original compiler custody is retained; no new large archive was created.
