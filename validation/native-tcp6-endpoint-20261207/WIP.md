# Stateful seven-protocol endpoint work in progress

The new 60-function Core HIA entry compiles to a 168424-byte object. It embeds
the qualified standalone TCP owner byte-for-byte and internal copies of the six
existing stateless bodies. Only the six internal empty-aux checks are replaced;
the old public sources and their rejection contract are unchanged. New HIA
dispatch owns protocol selection; assembly is not used for protocol selection.

An initial actual host call campaign passed TCP 4722 calls, 84 guard-page calls,
the six protocol campaigns (12466 accepted / 18741 refused, 289 mixed, 23
dispatch), and atomic UDP6 (5414 accepted / 1602 refused), with a persistent
state view injected into the existing stateless test harness. Every stateless
call left the complete guarded record unchanged. This is preliminary evidence,
not final qualification; dedicated mixed live-state and real e1000 campaigns,
compiled composition controls and final source binding are still pending.

The standalone owner checkpoint e288745 remains the complete qualified runtime
baseline. This composition adds no timers, socket ABI or loss recovery.
