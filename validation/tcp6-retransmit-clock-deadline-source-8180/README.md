# Deadline-bounded preparation for the rolling TCP clock

This separate HIA source connects the existing rolling clock initializer to the fixed minimum-epoch-limit helper. It adds one real caller, `prepare_for_deadline`, while preserving all 28 rolling-provider functions and both scalar helper functions byte for byte. The current default clock, timer, fixtures and owner paths are unchanged.

## Source interface

The new export takes four `u64` arguments: `state`, `record_capacity`, `latest_origin` and `configured_rto`. It calls the complete minimum-limit helper on the last two arguments. A helper refusal (`UINT64_MAX`) returns **0** before entering the clock initializer. Otherwise it passes exactly `state, record_capacity, L` to the unchanged three-argument `f10` and immediately returns that function's complete `u64` result.

The existing `f10` convention is normal success **1**, normal failure **0**. A review suggestion to return 1 for the new early refusal was corrected before source freeze: it would collide with success. No candidate with that incorrect return code was created or run. The new entry does not enable the clock, dispatch an IRQ, sample time, transmit a packet or schedule a timer.

## What the horizon means

`latest_origin` is an upper bound supplied by the caller. It is not a clock sample, the zeroed initial epoch, or a fact inferred from initialization. Let `T=rt_epochs(configured_rto)` and `M=18446744073709551598`. The copied helper accepts exactly when `latest_origin <= M-T-1`, and returns `L=latest_origin+T+1`.

For a future actual timer origin `A`, strict headroom follows only if both conditions hold:

- `A <= latest_origin`.
- `rt_epochs(actual_rto) <= rt_epochs(configured_rto)`.

Then `A+rt_epochs(actual_rto) < L <= M`, without unsigned overflow. Raw RTO integer order is insufficient because every non-menu value, including zero, normalizes to 60 seconds. The copied full-domain table is 1/2/4/8/16/32 seconds, with every other `u64` value taking the 60-second branch.

This is a conditional arithmetic horizon. Unchanged `f13` only accepts an active sample at `E<L`; terminal `E==L` is phase 3. Read-count limits, bounded arming retries, ownership, privileges, memory/device premises and the opportunity to obtain a real sample remain separate conditions.

## Complete composition and review

The program retains the rolling provider's `kernel-tlb.v1` profile and its seven existing exports, adding only the new export. The helper's separate `link-views.v1` program header is omitted; its two scalar function bodies are copied whole and remain private in this module. Compiler acceptance and generated calling conventions are pending.

The source relationship contains 31 functions, 148 blocks, 1,290 operations, 192 direct calls and 171 phi edges. A new in-memory text-only inspection checked complete function boundaries, all 1,481 function-local global definitions, call parameter/result/effect relationships, typed phi edges, exact body inheritance and the new entry's constants/branch/returns. The complete method and its original saved result are retained. It did not interpret HIA, compile a source, or execute a device or target.

## Existing consumer boundary

At fixed snapshot `2195db81faedc38eb4a1757068ccc42a94c9a176`, the real assembly initialization still calls `native_pit_prepare(state,512)` with two arguments and expects 1. The Python source selection still binds that symbol to the old clock source. The Linux-peer fixture inherits the same call. Later `rt_call -> clock_sample -> f13` obtains the actual global epoch; `rt_main.arm` stores it as the timer origin.

Therefore the default fixture cannot be silently pointed at this candidate. A separate caller transport must supply all four new-entry arguments under an explicit native binding and justify the origin/threshold envelope. Its source-generation relationships and ring-aware retained-log readers also need their own adoption. This package implements the HIA preparation dependency; it does not claim that those remaining caller paths are already integrated.

All prior qualified source and evidence objects remain unchanged. No old checker, fixture, compiler, HIA function, owner, target, guest or device path was invoked. Git refs remain ROOT-owned.
