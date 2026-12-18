# RAM positional file tail phases

The original positional RAM provider contains one large function for all nine operation values. Its original machine-code caller debt is 13,336 bytes, and the exported wrapper bound is 15,944 bytes. Once the surrounding VFS phases are lowered, this provider becomes a major contributor to the complete VM frame stack.

The candidate retains the original public readbuf/mutbuf/mutbuf ABI and link-views compiler profile. Admission and operation selection stay in the public function. Six private functions carry the original complete reachable tails for positional write, positional read, append, truncate, seek, and sequential read/write. Each public tail stub passes exactly its original block parameters and returns the helper result. The old transparent public-to-private shim is removed.

All 73 original body blocks have byte-identical copies in the candidate, with 122 copies across mutually exclusive tail closures. All four auxiliary functions are unchanged. Duplicating a common error or commit block across functions does not execute it twice on a path. No payload read, state read, store, branch predicate, loop, error return or write order is changed. The source relation contains the complete forward and inverse replacement and every copied block identity.

The six helpers have at most 11 HIA parameters, below the original private parameter limit16. Each declared entry block is physically first and has exactly the function signature. The exported wrapper still carries three views/six machine words. No new opcode, compiler overlay, loan rule, runtime alias check or Analyzer exception is used.

The unchanged-source cost model predicts a wrapper bound of 9,992 bytes, conditional on original compiler allocation. Combined with the current bridge, dispatcher, owner-RWF and preadv2 candidates, the full saved graph still requires 26,800 incoming bytes at the VM frame; the next maximum is the older open_owner/preadv path. The original boot rule remains 3 * incoming + 4096 <= 65536, so source estimates do not close the actual stack failure.

Actual compilation, link binding and original Analyzer acceptance remain pending. The previously observed actual thirteen-root run remains FAIL. Candidate files do not replace production source until their original-tool qualification is complete.
