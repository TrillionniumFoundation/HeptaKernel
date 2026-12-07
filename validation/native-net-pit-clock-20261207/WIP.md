# PIT0 and e1000 shared native IRQ checkpoint

The 26-function native HIA module compiles twice reproducibly with the locked RF-aware compiler. The prior failure and minimal call-effect repair are preserved, with all original compilation outputs.

The independent observer, full-state oracle, six compiled controls and CI entry are source WIP. No clock device execution has been credited at this checkpoint. Planned qualification is two real machine profiles for the positive case and each of six controls; all timer and network IRQ events, frames, owner state and raw observations must bind to frozen sources.

This is a conservative completed-epoch source, not exact elapsed time, a general timer service, TCP retransmission, or a guest socket ABI.
