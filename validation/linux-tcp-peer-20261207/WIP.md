# Actual Linux TCP peer checkpoint status

Polling qualification: PASS on PC and Q35 in both the original campaign and
final make-target campaign. Each Linux socket verifies 1,095 echoed bytes,
shutdown/write, EOF from a 512-byte receive request and successful close. Both
VMs exit 33. Native owner CLOSED follows actual TX completion and RX release.

Separate unpaced INTx boundary: aggregate FAIL. Original PC dispatch refuses a
new RX interrupt asserted after its TX ICR read; both guests exit 35. One Q35
schedule completes with both exits 33 and exact original wire/owner evidence.
No general IRQ concurrency or Hepta guest socket syscall ABI is claimed.
Full Linux acceptance remains HOLD.

See README.md, summary.json, frozen-inputs.json and the original archives for
complete retained evidence. Existing HIA protocol, queue, IRQ and raw entry
sources remain unchanged.
