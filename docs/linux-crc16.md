# Linux CRC16 in HIA

The exported `native_linux_crc16(seed:u32,data:readbuf)->u32` implements the generic CRC16 result from Linux `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, `lib/crc/crc16.c`. The normal polynomial is 0x8005 and the reflected polynomial is 0xa001. The source uses a bytewise recurrence with eight feedback steps, no table, no writes and no external calls.

The public carrier explicitly narrows the seed to 16 bits. This reproduces the original `u16` entry for every original seed and also defines conversion of wider u32 carriers. The return carries a zero-extended 16-bit raw CRC. No implicit starting or final complement is applied. An empty readable view returns the narrowed seed before any load. Shared stable views and unaligned byte addresses are supported; nonzero length still requires backing for every byte.

## Source and finite validation

The host reference retains the complete original 256-entry table and complete original function declaration/body. A function-name macro isolates its symbol; typedefs supply the original widths. A separate polynomial long division oracle uses the normal polynomial and bit reversal, with a maximum dividend degree of 23. Source-data review checks every table entry, zero plus24 linear basis inputs, all 65,536 seed states with byte0xa5, and every byte under 11 carrier seeds. The raw ASCII 123456789 values are 0xbb3d for seed 0 and0x4b37 for seed 0xffff.

The planned C fixture includes 74 lengths through 4,097, four byte patterns, eleven seed carriers including upper-bit conversion cases, every single-byte value, all 65,536 initial states, and the two known strings. Each vector crosses leading-guard, trailing-guard and unaligned placements. Read-only page protection and full backing comparisons check storage preservation. Streaming checks every split for selected short messages and boundary/middle splits for larger messages; each prefix is independently checked. Twenty-two separate zero-length FFI controls use null or inaccessible pointer carriers.

Planned totals: 222,310 native attempts, 214,830 ordinary calls, 7,458 streaming calls, 71,742 Linux reference calls and 75,471 polynomial checks. The input byte count is 3,133,992; full backing comparisons cover 222,288 allocations (1820983296 bytes at 8,192-byte capacity). These are planned counts until the original compiler and native campaign actually finish.

## Current qualification boundary

The HIA implementation, original reference, source arithmetic, fixture and ABI are present. HIA compilation, native execution, linked-image inspection and kernel-call-site integration remain pending. This component does not close the whole-kernel rewrite gates.
