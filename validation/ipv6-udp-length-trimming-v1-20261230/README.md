# IPv6 UDP length trimming: native execution

This batch binds the actual HIA implementation to the repaired UDP receive
length semantics. The parent is HeptaKernel commit
`3606c3188828ced1c3816fccf47fe4856bba27cd`.

* `ingress-result.json` contains the exact completed native ingress stdout:
  2,544 production calls, six unreadable-suffix calls and twelve detected
  compiled controls.
* `udp6-native.json` is the completed original echo runner report: 4,832
  production calls, 74 original protected calls, six new unreadable-suffix
  calls and eleven detected compiled controls.
* `udp6-atomic-native.json` is the completed original atomic runner report:
  7,171 atomic cases for each standalone/composed entry, all inherited
  regressions, 82 original protected calls plus six unreadable-suffix calls
  per entry, and ten detected compiled controls.
* `before-after.json` retains all 25 exact inputs, expected outputs and
  observed old/new native results. Every old entry refused these packets;
  every repaired entry matched the independent expected result.
* `native-evidence.tar.gz` retains native sources, original objects, linked
  objects, complete text, loaded libraries, compiler/rename inputs, reports,
  the original parent snapshots and the before/after execution driver.
  `MANIFEST.json` binds the archive and each original execution member.

The failed initial echo harness attempt is retained separately in the archive;
the corrected run is explicitly named `udp6-native-v2`. The kernel source did
not change between those two runs. The raw Linux socket probe returned
`EPERM` and remains blocked. This native batch credits zero new guest boots;
device evidence is published separately. Whole-Linux acceptance stays `HOLD`.

See [the implementation and reproduction commands](../../docs/ipv6-udp-length-trimming-v1.md).
