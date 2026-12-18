# Original subviews and disjoint compiler data restoration

The single data-only job `1a287a11979-774e-4566` completed with authoritative exit 0, complete durable streams, and a complete report. It read the original two XZ archives, checked all 1,458 regular members, and restored 39 subviews plus 42 disjoint files under `/var/tmp/heptakernel-8180-original-profiles-data-01/` as mode 0600 inert data. Original archive modes remain in the full report.

The 81 restored files total 17,909,551 bytes. The final measured physical inventory contained 88 files and 20,322,856 bytes, within the original 96-file / 128 MiB limits. Both original compiler binaries and their bootstrap reports were verified as data. No compiler, HIA program, linker, Analyzer, native fixture, or guest was executed. The only launched process was the frozen Python archive reader.

The complete 368,577-byte recovery report and both original bootstrap reports are immutable Git blobs. The raw original job start, terminal response, streams, stdout, and empty stderr are retained. Transfer retries reused the same upload IDs and exact offsets; failed SSH replies remain in transfer/readback history. These transport failures do not erase the successful process terminal.

The raw compiler bytes have original Git identities recorded by the reader; this packet does not claim that the compiler binaries were separately created as bare Git blobs. Their recoverable archive copies and the host mode-0600 copies are the preserved inputs. Future authorized compiler observers must independently admit the exact original files and execution boundaries.
