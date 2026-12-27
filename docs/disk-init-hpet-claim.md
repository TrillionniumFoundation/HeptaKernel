# First-arm HPET cleanup

The opt-in single-CPU claim variant starts from the disk poll HPET
program. It refuses an occupied PDPT entry, directory slot, leaf slot
or epoch before publishing any mapping. If the probe fails, it clears
only the entries it installed, invalidates the HPET address on this
processor and restores the zero epoch. An already running device keeps
its configuration. A failure after the enable write requests a disable
before dropping the mapping.

The host fixture supplies a private register page and three page table
pages. It distinguishes an occupied device, an unsupported width, an
unexpected frequency, an unavailable sample, deadline overflow, three
occupied page table slots and a saved epoch. It removes each obstruction
and immediately retries in the same task and clock state. The compiler
emits one INVLPG in the candidate object. The host-only variant records
its target in memory, so these trials do not establish hardware TLB
behavior. The test does not handle hotplug or concurrent clock users.

Build the parent with the disk poll HPET test. Use its build directory
for the following command.

```sh
python3 -ISB tests/test_disk_init_hpet_claim.py \
  --compiler "$KERNEL" --program "$NEW_DIRECTORY/build/rearm.hepta"
```

## Boot and replay

Run the following test with the same inputs as the disk poll image.

```sh
python3 -ISB tests/test_disk_init_hpet_claim_boot.py \
  --compiler "$KERNEL" --bootcall "$BOOTCALL" --hepta "$HEPTA" \
  --qemu "$QEMU" --output "$NEW_DIRECTORY"
```

For archived observations, add `--replay` and use
`validation/disk-init-hpet-claim-20261226` as the output directory.
The guest executes the HIA object with the privileged invalidation.
Each virtual board boots the same ten-millisecond poll disk twice.
With HPET disabled, the probe returns diagnostic 22, all three mapping
entries are zero and the clock history remains blank. With the device
present, two PIT deliveries complete the request and the expected
mapping remains live. The test also covers a second wait, 32 waits,
exhaustion and a private futex timeout on each board. All three table
words are read in the same stopped epoch as the scheduler state.
The observations do not measure stale translation behavior directly.
