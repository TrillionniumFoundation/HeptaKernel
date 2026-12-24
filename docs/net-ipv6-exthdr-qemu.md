# Opt-in QEMU e1000 IPv6 extension inspection

The host-native candidate in [net-ipv6-exthdr-inspect.md](net-ipv6-exthdr-inspect.md) is now exercised through an actual emulated e1000 RX ring and DMA memory. This does not change the default network route or any production driver/fixture.

Run with a locally qualified QEMU binary (the Dot test used the independently hashed QEMU 10.0.13 capsule), existing qualified Hepta Core and kernel compilers, and the original locked Linux source:

```
python3 tests/test_net_ipv6_exthdr_qemu.py --core /path/to/native-core --kernel /path/to/kernel/compiler-rebuilt-2 --linux-source /path/to/linux-7.3.4 --qemu /path/to/run-qemu
```

The test verifies exact existing e1000 observer, linker script, queue HIA and Ethernet admission source pins. It derives a **test-only** observer by replacing only the old protocol/submit segment; original preflight, RX DD/EOP/error/descriptor address/length/padding guards, independent RX release, same-descriptor double-release refusal, configuration checks, and ring progression are retained. The guest calls the new composed native inspection entry with the actual DMA frame and guarded separate metadata destination. It checks whole DMA/MMIO unchanged after inspection, unchanged scratch guard beyond the three metadata bytes, captures RX length/status, returns the inspector offset/next-header/fragment bytes, and computes a test-side IEEE CRC32 of actual DMA bytes. Host compares CRC32 of the input frame; that is **not** a physical Ethernet FCS measurement.

The test builds a Multiboot x86-64 guest with the original e1000 split-queue HIA, original Ethernet admission HIA, new IPv6 traversal HIA and small non-HIA view adapter. Actual machine code of every HIA subject is compared to the final guest .text, preserved in ELF32 transport. Fresh QEMU instances use an isolated socketpair peer and no outside network; no frame is transmitted by the guest.

## Actual Dot result

- Machine pc, QEMU 10.0.13, TCG, emulated e1000.
- 96 complete incoming frames across six wraps of the 16-slot ring. Each observed length/status, DMA CRC32, Linux parser output and guarded side effects matched independent host oracle. 0 TX, exit33 (guest success marker P).
- 4 separate real received-descriptor corruption controls (address, length, EOP, error) each refused before inspection and preserved original footprint; 0 TX, exit33.
- Normal guest SHA256 `66f70cb26ff07058ee2191b75ef4cc3baa1f78074ec135ea61a9733ad160d199`
- Normal serial SHA256 `2a89a936419f88b43218dc456ffce6db805a9135e3abcbf7cbad952acb6c03dc`
- Derived observer SHA256 `0c077ad61cd5ff23844f7e38d8315710ff0888cfecd172e975bbef385eeec77a`
- Exact kernel compiler SHA256 `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78`
- Descriptor error image hashes: address `a4ee4aab51cfa7f7aac6ba1c6e94f653f120718bbf9aa3d4377f814f217038f4`, EOP `2931ac024dfc5d61a229179a9533a41b92064ed5864bf142a5f131a429025bfd`, error `1fba36939d5c006fc27c73d20cad3d0c7a2bccfcbb123e2761a3e455382b0ae1`, length `99b7e7a055cbdd5a4d51dbfe477970f5e5e26c068cec765eaf170b4c965f98f9`.

Physical NIC, full Linux networking, hardware FCS reception, forwarding, transport delivery and production adoption remain distinct open gates. The metadata is deliberately never published as a packet, and native RX release is the unchanged original ownership path.
