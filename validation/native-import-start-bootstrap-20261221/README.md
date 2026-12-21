# Import-start bootstrap assembly evidence

The final fresh static campaign assembled the fixed runtime101 predecessor
and the independently derived import-start candidate, checked their resident
storage and transport, and rejected seven unexecuted decoded controls.

The retained report binds 13 frozen source files, both complete relocatable
objects, exact assembler identity, command outcomes and standard streams. All
120 original resident symbols retain their section-relative offsets. The
107-byte copy occupies `.data` offsets [624,731), and exactly 33 formerly zero
bytes change there. The canonical `.rodata`, all other `.data` bytes and the
resident relocation semantics remain bound. The observer verifies the six
machine argument words, both full 64-bit result guards and the 25-to-24 CALL
transition.

`artifacts.tar.gz` retains every file from the final qualification directory;
`artifact-manifest.json` binds every archive member. The archive verifier reads
and hashes the members without extraction or execution:

```sh
python3 -I -S -B validation/native-import-start-bootstrap-20261221/verify_archive.py
```

The [implementation document](../../docs/native-disk-init-import-start-bootstrap.md)
gives the reproduction commands and remaining complete-image obligations.
This package qualifies relocatable assembly and storage preparation. It does
not select the candidate as the default runtime or grant native/guest execution
credit. Complete 102-object linking, physical views, stack proof and guest
qualification remain separate.
