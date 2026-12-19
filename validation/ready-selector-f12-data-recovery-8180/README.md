# Fixed f12 data recovery

After the execution connection returned, three earlier temporary directories were absent. The retained workspace had no available blocks: the new directory creation failed with ENOSPC (bbc8c6); the read-only disk report was 76e561. A new directory on the available temporary filesystem was used for ordinary data. No existing workspace files were removed.

The new 7,303-byte recovery reader checks all sixteen parts of the previously published archive, its complete compressed identity, and all 138 regular data members (11,948,578 member bytes). It writes only the fixed stack module's source and object, with mode 0600, and compares complete output bytes. It does not extract or execute the archived compiler, observer, or any target code.

The original recovery invocation is ceb373, exit 0; its complete stderr is empty. The saved-output read is 4983e1. The recovered object is ee8035b0ebab314f02a2bfa7f262f80721dd24bd (73,120 bytes) and source is d4de068775008199b30699cd89f756220d5b8f6a (85,613 bytes). All seventeen inputs and the reader source are reread completely after recovery.

This supplies immutable inputs to new, separately reviewed f12 work. It does not reproduce, replace, or upgrade any earlier producer's result. The [six-object byte binding](../ready-selector-f31-six-object-binding-8180/README.md) and its original archive identities remain unchanged. No kernel or whole-system completion gate changes.
