# Packed bitmap weight and PMM consumer source argument

Status: source implementation only. Original compilation, linked objects, native comparison and active PMM integration remain pending.

## Exact packed extent

Let n be the u32 bit count, q=floor(n/64), and r=n-64q. The adapter calls the already qualified HIA __bitmap_weight provider with 64q bits. Its word-padded extent is exactly 8q bytes, which is no larger than ceil(n/8). It then reads floor(r/8) complete bytes and, only when r mod 8 is positive, one partial byte. All adapter offsets are below ceil(n/8). For n<=2^32-1 this extent is at most 2^29 bytes; every byte offset is at most 2^29-1. No index wraps.

The original provider result counts exactly bits [0,64q). Each tail-byte step counts the next eight bits and decreases the remaining width by eight. The final mask has width 1 through 7, so its checked shift is valid and excludes all byte-padding bits. The accumulator never exceeds the number of consumed valid bits, hence is at most n and cannot wrap a u32. For n=0, the provider receives zero and the adapter reaches done without a byte load. All input reads use their supplied extent. The adapter introduces no writes.

The private Kernighan word counter is copied in full from source e1d091e162c5632fcd1a60e2b2f229aaa608c0ee with only its declaration name changed. The new source imports the original provider rather than substituting a host implementation.

## PMM count equivalence and rejection order

The previously qualified candidate d6415ccc5bff5073c095cc8bd4aa72559d1ac51d validates a 64-byte header followed by count packed bits, with 1<=count<=65536. Its exact length gate admits 64+ceil(count/8) bytes. Therefore the new packed-weight request for count+512 bits has precisely the already admitted extent; the original word-padded bitmap_weight contract alone would not provide this property.

The first find-next-zero query checks only [512,512+reserved). It returns the interval end exactly when every reserved bit is set, matching the old scan's first possible bitmap rejection. On this accepted prefix, let W(x) count set bits in the first x state bits. Stable read-only input gives W(count+512)-W(512)=the number of occupied bitmap bits. Subtracting that count from count gives exactly the old scan's number of zero bitmap bits. Both population calls fit u32 (at most 66048 bits), the population difference is nonnegative, and the final free count lies between zero and count.

The original set-bit search in the byte padding runs before the original free-count comparison. Thus padding rejection still precedes result 5, and reserved-prefix rejection still precedes both. All other shape, metadata, geometry, padding-header gates and exact status values are preserved. The complete source relation contains only the new import and replacement of the previous repeated zero-scan blocks; f0, read_word and all remaining source bytes are unchanged.

## Qualification still required

The existing 608-state PMM fixture and three guarded placements can compare the original baseline with this candidate while linking the find-bit provider/packed adapter plus the new weight provider/packed adapter. This is a proposed six-object test graph; actual graph counts, machine bytes and stack requirements must come from the original compiler and byte readers. It is not a current machine result.

Dedicated packed-weight tests must include exact byte-end guards, all partial-byte widths, zero-length inaccessible views, u32 bounds in the source argument, and native finite counts above 65535. Active allocator, COW, guest and concurrent-state acceptance remain separate gates.
