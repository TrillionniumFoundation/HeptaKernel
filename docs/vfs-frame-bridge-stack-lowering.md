# Frame bridge stack lowering

This inactive source addresses the retained ordinary VFS branch exposed by the actual thirteen-root failure. The original VM-frame root needed 114,016 bytes under the unchanged policy; its incoming requirement was 36,640 bytes. Twelve other requested roots passed. This source does not change that historical result.

## Structural change

The original resident bridge performs shape, packet and stage-in work in a private preparation function that returns before the dispatcher call. Its stage-out work moves to a private completion function. The public resident bridge retains the original three disjoint context loans, dispatcher call, loan ends and result order.

The public frame bridge first calls a private route/preparation function. That function contains the original complete body except that the ordinary resident call and exit cleanup are represented by private return values. Original u32 terminal statuses are zero-extended into the low 32-bit domain. The ordinary continuation is 2^32. An exit continuation is 2^33 OR (number shifted left 8) OR status, where existing routing proves number is 60 or 231 and the existing mask proves status is in 0..255. These three domains are disjoint. The public function decodes only values from this private producer.

An ordinary continuation performs the original resident call, ends both loans and invokes the original result-write/publication blocks in a private completion function. An exit continuation invokes the complete original exit-cleanup block unchanged. The stored exit status, syscall number, cleanup result and process state retain their exact write order. Shape errors, stopped-state 17, capture errors, metadata results and exit 16/18 statuses are preserved. No private continuation value reaches the public u32 return.

## Source relation and borrowing

Three complete textual replacements reverse to the exact 154,519-byte original. Seventy original function bodies remain byte-identical; five private functions are added, for 77 total. All four imports, both exports, the profile and effect declarations remain unchanged. New helper boundaries carry the existing whole views or scalars; no active child loan escapes a function. No new memory region or scratch write is introduced.

The preparation route's checked left shift is always by 8. Its number fits in one byte; status also fits in one byte. Therefore their bit fields are disjoint, the 2^33 marker cannot overlap them, and the low-byte mask plus right shift/mask recovers both original integers. Original u32 terminal values are strictly below the 2^32 ordinary marker. This establishes exhaustive, collision-free return routing on every admitted source path without executing sample cases.

## Conditional stack estimate

The original saved prologues match 600 + 16 times the count of typed SSA names. Under that conditional source-cost model, frame own debt drops from 4,568 to 1,096 bytes and resident own debt from 1,576 to 968. With all old providers retained, the identified ordinary path estimates 32,560 incoming bytes and outlined exit path 32,656. That remains above 20,480. The bridge source is one part of the separately authored dispatcher, preadv2 and owner reductions.

This estimate includes all return-address words. It is not a compiled result or complete graph proof. The original 65,536-byte limit and three-times-incoming-plus-4,096 policy remain unchanged.

## Qualification

No candidate parser, compiler, native code, linker or Analyzer was invoked. Original inputs and policy are untouched. The source remains inactive; all new object and stack qualifications are null. ROOT owns publication, original compiler admission and the subsequent complete thirteen-root acceptance.
