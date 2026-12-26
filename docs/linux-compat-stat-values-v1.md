# Linux x86 compat stat copied projection (v1)

Independent ordinary native HIA adaptation of original
`fs/stat.c cp_compat_stat` at
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, distinct from existing native
LP64 fstat/newfstatat routes and the new statx value projection. It only
projects an already-supplied record; no actual filesystem, path, stat,
identity, namespace, sysctl, config, permissions, real user pointer or
usercopy is read or implemented.

`native_linux_compat_stat_values_v1` admits exactly 216 little-endian
input bytes: 192-byte native LP64 kstat, already-mapped UID/GID u32 words
at 192/196, explicit overflowuid/gid fallback u32 bit patterns at 200/204,
and explicit UID16 profile u64 (0 or 1) at 208. Output exactly 64-byte
x86 compat_stat. The original raw kuid/gid in kstat do not determine mapped
identities. Supplies are already mapped numeric values; no mapping,
configuration or fallback source is inferred. This is a value model
of the original selectable CONFIG_UID16 condition, not a claim about the
current configuration of any live kernel.

Original x86 compat_stat device fields are four bytes, so the two original
old_valid_dev checks conditional on smaller-than-four-byte devices do
not fire. Original new_encode_dev is exactly (minor&255)|(major<<8)|
((minor&~255)<<12), using supplied 32-bit dev_t split at 20 minor bits.
The original ino assignment refuses >UINT32_MAX, nlink rejects >UINT16_MAX,
and (u64)size greater than MAX_NON_LFS=0x7fffffff rejects, including negative
signed sizes. The HIA candidate preserves that order, with all output writes
after those original content checks. Errors are unsigned -75 (EOVERFLOW);
invalid shape or explicit UID16 profile is a separate unsigned -22 adapter
refusal. No output byte is changed on either refusal.

Original CONFIG_UID16 on uses original SET_UID/GID high-to-low conversion:
mapped IDs with any high16 bits choose the explicitly supplied fallback
cast to old_uid_t/old_gid_t; mapped IDs <=65535 retain value. With UID16 off,
the original macro returns mapped ID; 16-bit assignment truncates instead.
Fallback words are supplied as arbitrary int bit patterns, not fetched from
a live configuration; their low16 value is the original cast. All other
original fields narrow normally, including timestamps and blocks; the two
unused four-byte words are zero by original memset. No hidden normalization
or saturating timestamp/counter policy.

## Actual original C validation

Whole original cp_compat_stat C body, original kernel new_encode_dev and
old_valid_dev functions, original highuid header CONFIG_UID16 macro branch,
actual kstat and compat_stat definitions and offsets are compiled in the
original LP64 setting. The C oracle replaces only identity lookup with the
explicit local already-mapped inputs and copy_to_user with a local byte
observation. Both CONFIG_UID16 off/on are truly compiled in GCC -O0/-O2
separately; original Kconfig selectable condition is source-pinned.
This is not an actual Kbuild runtime config switch. Native i386 does not
execute this x86_64 compat route and is outside this specific projection.

Two genuine native HIA builds each match 4,484 cases across the two actual
C configurations (1,729 accepted and 513 EOVERFLOW in each), plus 40
no-write shape/profile guards. Six compilable behavioral mutants detect
ino/nlink/size boundary, wrong UID16 fallback, wrong encoded minor and using
raw ID instead of supplied mapped value. Independent byte model matches
original C and HIA. Two independent cold work directories produce exact
receipt bytes. One previous already-published HIA author helper source is
locked and unchanged.

```sh
python3 tools/author_linux_compat_stat_values_v1.py --linux-root /path/to/pinned-linux --output /tmp/compat-stat-values.hepta
cmp src/linux_compat_stat_values_v1.hepta /tmp/compat-stat-values.hepta
python3 tests/test_linux_compat_stat_values_v1_native.py --linux-root /path/to/pinned-linux --compiler /path/to/pinned-disjoint-compiler --build /tmp/compat-stat-qualification
```

Actual receipt: `compatibility/linux-compat-stat-values-v1-local-receipt.json`.
