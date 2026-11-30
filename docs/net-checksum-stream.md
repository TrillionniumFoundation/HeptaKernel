# Native Internet checksum over byte fragments (scoped HOLD)

The HIA `f0` reads a borrowed buffer, with no output or state memory writes.
The first five bytes are uncomplemented sum (u16 LE), pending byte code
(u16 LE), and operation (u8). Pending code zero means no byte; 1 through
256 represent octets 0 through 255. Start with both words zero. Operation
zero accepts 0–65,535 subsequent bytes in network order; the result packs
the updated sum into bits 0–15 and pending byte code into bits 16–24.
Feed those two words into the next call. Operation one requires no payload
and returns the complemented 16-bit checksum, padding a final lone byte
on the right with zero. Any other shape or state returns 0xffffffff.
Borrowed regions must be valid per the existing ABI.

Unlike the scalar fold/merge in #291, this implementation takes raw
bytes and carries position through odd and empty fragments before
[RFC 1071](https://www.rfc-editor.org/rfc/rfc1071.html) finalization.
Its numerical result is a network-order word value; do not reinterpret it
as a packed x86 Linux __sum16. This pure arithmetic function does not parse
packets, inspect socket state or synthesize a pseudo-header; callers must
provide those bytes in order where applicable. It does not apply the
protocol-specific sentinels for UDP or implement skb, NIC offload or live
networking. No Linux obligation rows advance.

Run `python3 -I tests/test_net_checksum_stream.py --compiler /absolute/path/to/native-compiler`.
The test pins the compiler, links the resulting object without undefined
symbols, verifies its loaded text byte-for-byte, and compares each HIA
fragment prefix with an independent Python whole-buffer calculation.
It also checks published vectors, input/reply/state memory contents,
malformed wire shapes and three separately compiled semantic controls.
