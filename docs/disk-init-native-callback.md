# Native callback from the syscall capture owner

Add `--native-callback` to the [resident callback build](disk-init-captureview.md).
This profile requires the direct trap and capture-view owners. Omission
retains the previous entry conventions.

The HIA record and argument constructors now select the native callback
address in the user context and prepare-user slot. The changed layout
places all exception vectors before the user IRQ, timer and callback.
The native syscall capture owner precedes the callback. Both constructors
validate the new order. Their sources, linked pointer inputs, native
objects and initialized bytes are bound independently.

```sh
python3 -I -S -B tests/test_disk_init_native_callback.py \
    --bootstrap-compiler "$BOOTSTRAP_COMPILER"
```

Run the ordinary and register-only guest tests and replays described in
the linked build. The selected image has no `syscall_callback` symbol,
no assembly frame transfer and no callback-vector load in the caller.
The stack proof binds capture's alignment and indirect CALL through RAX,
its eight-byte return word and the next instruction in the high mapping.
The live frame consumes 160 bytes, so the callback starts with 168 bytes
already in use. The return to capture on getpid consumes that one return
word. Exit halts inside the native continuation.

On PC and Q35 the exit and getpid/exit traces check RAX, RDI and RSP at
the high capture site and the next RIP at the native callback. Guest
memory checks tie the selected target to the GS descriptor. The six
observed call sites include two getpid resumptions. Negative tests change
each recorded target and reject obsolete callback labels.

This contract still uses the 32-bit bootstrap and the transfer to the
long-mode bootflow. It covers a fixed one-BSP image. Full Linux
acceptance remains on hold.
