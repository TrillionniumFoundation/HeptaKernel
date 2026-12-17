# Native FIONBIO component

This candidate adds ioctl(FIONBIO, 0x5421) to the resident ordinary-file model as one separately compiled HIA userviews object. It is based on 4b95e1d0c83c5f56b354b31bd09b1ad672deb6be; that 105-object runtime is unchanged.

The frame entry accepts the raw160, resident copy-window8192 and context122880 roots. It selects only low32 syscall16 and command0x5421. All other requests return the private u32 decline0xffffffa1 without modifying any root; the runtime caller must then reload its roots and call the retained provider. The component does not import the outer usercopy frame or widen the existing privileged-import list.

For a selected request, the retained frame adapter validates and captures the original registers. The ordinary preflight resolves low32 fd to a live canonical OFD and validates the original graph before any user-memory access. Legacy input uses the complete resident [0x600000,0x602000) window, including four-byte input crossing its two pages. The last complete input starts at0x601ffc. The original fallback provider keeps its separate4096-byte root. Owned input uses the unchanged planner with direction0 and the exact native_disk_init_usercopy import. A short plan or transfer cannot reach the state commit.

The commit receives a u32 decoded from all four copied bytes and the preflight OFD identity. It rechecks the target and changes only its persistent sidecar word to0 or2048. Every nonzero int32 bit pattern enables NONBLOCK. APPEND, access mode, cursor, CLOEXEC, canonical epoch, file data, other OFDs and the existing96-byte NONBLOCK transaction remain unchanged. Original begin/end still own lifecycle reconciliation.

The three public exports all have contract4 metadata. Preflight and commit use only ordinary buffer/scalar operations and effects; they are not presented as contract1 objects. The frame has the two existing exact imports: the ordinary usercopy planner and the permitted privileged usercopy terminal. The source retains the original frame adapter and canonical FIONREAD graph helpers through exact function/symbol renames.

The pinned Linux source is7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Its fd lookup precedes the security hook and get_user(int); four-byte read failure leaves f_flags unchanged, and success changes only O_NONBLOCK on the shared struct file. The source snapshots under tests/linux_reference/fionbio_locked preserve the original Git blobs.

This checkpoint contains executable HIA source and its explicit ABI. It does not claim native compilation, host behavioral qualification, physical usercopy, guest execution or default runtime acceptance. Those require retained actual reports. Full Linux acceptance remains HOLD.
