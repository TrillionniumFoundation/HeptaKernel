# Ethernet IPv6 source-loopback admission

## Implemented behavior

The Ethernet-specific admission function now rejects an IPv6 source address of
`::1` before any reply or endpoint write on the checked caller paths. This is a
source implementation change in five existing HIA modules, with the corresponding
Python oracle and source documentation updated. Public signatures, return codes,
success lengths, all previous refusal branches, and the generic IPv6 reply module
remain unchanged.

The five HIA changes each add the same 1,268-byte source guard. The guard changes
one old success edge and adds four blocks. It reads source bytes at offsets 22
through 37 only after the old admission has succeeded, including its minimum
62-byte input extent. It returns the existing refusal value 4294967295 for the
loopback source. The new blocks have no stores or calls.

The loop accumulates the bitwise OR of each source byte XOR its corresponding
loopback byte: fifteen zero bytes followed by one. The accumulator starts at zero.
For u8 values, its final value is zero exactly for the loopback address. The loop
visits indices 0 through 15 and terminates without usize wrap.

## Fixed Linux reference and interface scope

The primary reference is
[gregkh/linux at 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d),
specifically
[net/ipv6/ip6_input.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/net/ipv6/ip6_input.c)
and
[include/net/ipv6.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/net/ipv6.h).
The full source files and the original primary-repository read responses are
preserved under `reference/`.

Linux applies its source-or-destination loopback refusal when the receive device
is neither a loopback device nor an L3 master. This package uses the same interface
restriction as a premise for the existing dedicated Ethernet path; it does not
add runtime inspection of device flags. The existing complete destination match
against `fd00::2` already excludes destination `::1`. The new guard supplies the
source half. This is not a claim of complete Linux IPv6 receive equivalence.

`src/ipv6_echo_reply.hepta` and its generic loopback semantics are unchanged.
Existing upper-layer protocol checks retain their original roles. The unchanged
generic IPv6 path continues to perform its version checks.

## Maintained source composition

The fixed snapshot is
`5d0366e15f5e1b24a93b3a5faf6cf5f7a4ca1748`. The complete immediate
`src/net_*` inventory at that snapshot contains 25 files and 985,334 bytes.
Within this explicit source universe there are five definitions and seven calls
of the admission function, all in the five maintained modules. This is a bounded
source inventory, not a whole-repository semantic absence claim.

The static result verifies five complete-source relationships:

1. The full admission body is embedded in the Ethernet reply module.
2. The full admission body is embedded in the ICMPv6 module.
3. The six complete protocol units remain the endpoint module's suffix.
4. The TCP endpoint retains the complete TCP owner and renamed endpoint, including
   exactly its six pre-existing auxiliary-view changes.
5. All five admission bodies match the canonical body, except the TCP copy's
   pre-existing `empty=true` auxiliary-view difference.

Across the five modules, 105 other whole-function occurrences remain byte-for-byte
unchanged. The oracle change is exactly 53 bytes. Existing test composition
assertions, build rules, runtime workers, ctypes code, and generators are not
edited or invoked. The new source checker independently verifies the same
whole-byte source composition relationships. The documentation preserves its
historical runtime account and explicitly distinguishes these new source hashes.

Six caller records cover direct reply/ICMPv6 refusal, endpoint dispatch, and the
TCP endpoint's stateless fallback. Their relevant paths perform no writes before
the new refusal. The TCP prefix's earlier calls are checked as a finite read-only
closure. The assembly adapter's admission-before-reply ordering is also checked.
These are source relations under the original valid, stable, nonoverlapping view
premises; they do not establish physical memory mapping or concurrency behavior.

## New static observation

`tools/check_net_ethernet_ipv6_loopback_source.mjs` is a new source-data checker.
Its whole fixed inputs are listed in `frozen-inputs.json`. It parses the complete
selected HIA functions with a closed grammar, validates typed SSA, branch arguments,
reachability and dominators, and checks the exact old/new inverse transformation.
Each updated admission has 14 blocks, 103 operations, nine read sites, no writes,
no calls, and its two unchanged checked shifts.

The checker checks all 65,536 u8 OR-zero pairs and 512 u8 XOR-to-zero pairs against
the loop invariant using exact integers. It does not evaluate HIA instructions or
construct packet buffers. Four finite metadata refusal controls are also checked.
The new u8 XOR's types are connected to an existing same-profile u8 XOR in the
unchanged UDP6 source; compiler acceptance of the changed modules is not inferred.

The frozen invocation used an empty inherited environment, a 30-second external
wall limit and a 128-MiB Node old-space limit. Its sole original terminal is
`0d4141`, exit 0, with no session or polling records. Full stdout is 696 bytes;
stderr is empty. The report is `static-01/static-report.json`, whole Git identity
`333fd49b5d25dd7921e7a78c5322c1b77d5bdfe9`.

All 45 input files, the frozen manifest, and the checker were ordinary 0600 files:
47 whole files totaling 1,572,199 bytes. Preparation, static syntax-only checking,
and final readback retained whole identities and stable stat fields. All 47
postreads matched. The output directory contained only the complete report and
no failure marker. The original terminal and complete streams are independently
retained; marker absence alone is not treated as execution success.

The initial workspace recipe was never invoked: a read-only capacity observation
led to a fresh /tmp location before materialization. Both the original recipe and
the exact location-only revision are preserved in the original execution record.
There was one static checker call and no failed or repeated checker invocation.

## Evidence and qualification

- `source-derivation.json`: complete before/after identities and exact reversible
  source changes.
- `source-snapshot.json`: original fixed commit/tree responses and all 25 source
  inventory identities.
- `frozen-inputs.json`: every complete input identity and its fixed origin.
- `preparation-01/preparation.json`: complete 47-file preparation receipts.
- `static-01/original-execution.json`: original preparation, syntax, invocation,
  complete streams, and saved-result capture records.
- `static-01/static-report.json`: complete static relations and postreads.

Status is `SOURCE_STATIC_LOOPBACK_ADMISSION_CHECKED_NOT_COMPILED`.
This package makes zero HIA evaluations, compiler calls, target calls, guest calls,
network packets, old-method calls, and old-test imports. No existing native or
device report is reused to qualify the changed source. Native compilation,
machine semantics, device behavior, and full-system gate closure remain outside
this observation.
