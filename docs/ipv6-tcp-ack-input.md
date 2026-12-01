# Scoped native IPv6 TCP ACK admission (HOLD)

This opt-in native HIA wrapper retains the exact receive-window parser from
#397 as private function bodies. It accepts a stable eight-byte big-endian
SND.UNA/SND.NXT snapshot in the otherwise unused reply buffer and the
existing eight-byte RCV.NXT/RCV.WND snapshot in the state buffer. Both are
read-only by contract. No bytes are written. After inherited checksum,
option and receive sequence admission, ACK must be set and RST/SYN clear.
The flight interval must be shorter than 2^31, and the modular ACK distance
must be within the closed interval [0, SND.NXT - SND.UNA], including equality
at both endpoints. The return is the inherited packed payload view or
0xffffffff. Older ACKs are outside this qualified path, not a claim that
an RFC-compliant TCP implementation must drop them. FIN is still subject
to the inherited receive sequence test.

The independent oracle lifts the circular send interval into ordinary
integer coordinates. It exercises wrap, half-space ambiguity, duplicate
and advancing ACKs, flags, malformed inputs, read-only guard pages and
independently compiled mutations. Stable accessible buffers and trusted
snapshots remain caller obligations; no TCP connection authority, ACK
state update, retransmission, trimming, socket, NIC/DMA or packet I/O
is established. All 17 HOLD gates, 422 syscall obligations, original
budgets, historical failures and production locks remain unchanged.
