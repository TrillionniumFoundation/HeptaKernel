# Actual original public pure numerical KUnit test bodies (ordinary fixture)

The earlier vector-array proof parsed six public stock Linux KUnit
arrays and executed equivalent individual checks; it did not execute
the original test bodies. This new proof compiles the **unchanged six
original KUnit C translation units** (gcd, int_log, int_pow, int_sqrt,
polynomial, rational), with exact Git blobs fixed in the original
receipt and same Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.
A local minimal C fixture implements only parameter iteration,
description callbacks and equality assertions. The original arrays,
test bodies, registration declarations, and original arithmetic C
reference source are unchanged. GCD uses the previously fixed original
pure slow body; no static key/cache path. Original warning handling
is a local ordinary test counter. Not the actual kernel KUnit runtime.

Actual per profile: 82 original cases, 90 equality assertions and 82
description callbacks. Three original x86-64 C profiles O0/O2/UBSan
and both actual preferred-v23 native library link orders, each with
LP64 standalone and LP64 linked polynomial typed bridge, produce exact
assertion transcript digest 18019639635361193201. Both native link
orders with explicit copied32 numeric profile produce digest
2348589971364961521. Actual original C compiled genuine ELF32 i386
under QEMU O0/O2 each must match that exact digest internally,
same counts, and exit0; no native HIA i386 backend is claimed.
Same original KUnit C body and arrays are used on both width profiles.

Thus 11 positive actual suite runs (3 original host, 6 actual native
host, 2 true original i386) = 902 cases/990 original assertions,
all zero failures. Separate wrong expected first GCD row control in
each original host, native host and genuine i386 returns exit1;
original source remains unchanged in positive profiles. Native
rational and polynomial bridges explicitly serialize only the bounded
numeric descriptors, assert untouched input and surrounding output
canaries; scalar typed external calls directly bind the exact cold
v23 libraries. No copied synthetic test-array replacement.

Reproduction:
```
python validation/native-linux-upstream-kunit-body-ordinary-20261224/run.py \
  --upstream /path/to/exact-six-stock-kunit-files \
  --gcd /path/to/exact-original-lib-math-gcd.c \
  --pack /path/to/preferred-v23-cold-pack \
  --qemu /path/to/exact-qemu-i386 \
  --libgcc32 /path/to/exact-i386-libgcc.a
```
All required public-source identities, actual local QEMU and i386
libgcc identity, and actual pack ELF/header identities checked.
Prime cache/stateful KUnit suite deliberately not executed; neither
real kernel state, scheduler, device, hardware, privileged operation,
actual KUnit kernel execution nor production caller substitution.
