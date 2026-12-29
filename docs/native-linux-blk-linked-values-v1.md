# Block numeric HIA linked gate

The five independent source-locked candidates (geometry, regular/discard
alignment, request sizing, limits, and unit sizing) are compiled to real
native x86-64 ELF objects. All five objects are linked together into a
single no-undefined, no-runtime-library-dependency shared object. A second
link reverses object order. Both must export exactly the five expected
symbols and produce the same validated scalar results.

The test host passes copied numeric results from rounded sector limits
to unit sizing and request geometry, and boundary selection to geometry.
It also checks alignment values and no-write rejection on each export.
Each step compares both original GCC compiled optimization profiles and
an independent Python model. This is host-orchestrated scalar dataflow,
**not** the full original Linux request-processing path; the HIA functions
are not claimed to call directly across object boundaries. No live device
access, actual request/queue operations or kernel integration is tested.

Run with the source basenames required by all five source locks in one
directory:

```sh
python tests/test_linux_blk_linked_values_v1_native.py \
  --compiler /path/to/qualified-disjoint-compiler \
  --build /path/to/scratch \
  --original /path/to/pinned-source-files
```

The test creates a fresh temporary build subdirectory, reasserts each
upstream and fixture identity, cold-compiles twice per source, and links
both orders. The retained receipt identifies exact object and library
digests, comparison/call counts and combined transcript.
