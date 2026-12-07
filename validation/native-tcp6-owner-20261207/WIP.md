# TCP6 connection owner work in progress

Status: UNVALIDATED. This checkpoint adds a complete first HIA owner draft and
its independent Python wire/state model, written while the executor was offline.
After recovery, the actual locked Core compiler emitted a 71,408-byte ELF.
The initial host campaign executed 4,722 native calls: 2,373 responses, 1,601
accepted without output, 748 nonmutating refusals; all complete frames/state
records matched the independent model. This is preliminary host evidence, not
full qualification. Protected pages, compiled negative controls, actual e1000
wire/state observations, old-wrapper regressions and final input binding remain.
No device/socket/retransmission completion is claimed.

Planned first boundary: one passive fd00::2:7 TCP connection, LISTEN/SYN_RCVD/
ESTABLISHED/LAST_ACK/CLOSED; exactly one output segment in flight; 512-byte echo
queue; peer MSS/window-limited sends, ACK-driven segmentation, zero-window queued
data, sequence arithmetic modulo 2^32, complete IPv6/TCP checksum and option
shape validation. SYN retries are idempotent. Out-of-order and duplicate payload
receive a current ACK without duplicate delivery. FIN consumes sequence space
and is sent only after preceding output is acknowledged and peer credit permits.
A terminal connection is not silently reused. The boot caller provides ISS.

Canonical 640-byte record: magic [0,4), phase/received-FIN/sent-FIN at 4/5/6;
ISS/UNA/NXT/RCV_NXT/IRS u32 little-endian at 8/12/16/20/24; peer window/MSS/port
u16 at 28/30/32; peer MAC [34,40), IPv6 [40,56); WL1/WL2 u32 at 56/60;
queue length/sent/output offset/output length u16 at 64/66/68/70;
output sequence u32 at 72; zero reserved [76,128), queue [128,640).
Initial input is an empty frame with zero record except caller ISS [8,12).
Every call requires a 640-byte state and at least 586-byte nonaliasing output.
Result 0 means accepted with no output, UINT32_MAX refusal without mutation,
and positive values give the complete Ethernet response length.

No automatic timeout/retransmission, socket ABI, active open, multi-connection
owner, congestion controller, IPv6 extension/reassembly or general TCP claim.
Parent requested first checkpoint stop before clock/retransmission integration.
Old six-protocol stateless public wrappers and empty-aux refusal must retain
independent regression; protocol dispatch must remain HIA, not observer ASM.

Actual preliminary observations (not completion evidence): locked Core compiler
accepted call chains with 48, 64 and 65 functions under empty PATH. This proves
only these samples compiled, not a general function limit. QEMU 10 user hostfwd
rejected an IPv6 guest address. Host IPv6 raw socket creation returned EPERM.
An unprivileged passt/QEMU stream path is under investigation for an actual Linux
socket client. A real external framed-wire peer and full state oracle remain
required even if that client route is unavailable.
