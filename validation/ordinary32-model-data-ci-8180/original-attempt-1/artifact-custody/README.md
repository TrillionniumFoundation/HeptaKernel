# Original model CI artifact custody delta

This package adds the original artifact ZIP to the previously sealed original-attempt-1 capture. It does not change that capture or repeat its model operation.

The dedicated GitHub artifact tool was called once for artifact 17289255787 from original run 50426370868, attempt 1, head 87212a441f610a90d4e29c797c0a1b911977ecf3. Its reusable file reference supplied the original 36,162-byte ZIP. The complete SHA-256 is 5ed673afba9bfddcc06901491ae025bf7a6bc47a34f49bbce93db05670319061, equal to the original server digest. The binary Git identity is 87e6436a7026230d196ca0cfcbfb6a8367860025.

`original-artifact.zip.base64` is a canonical base64 transport of all ZIP bytes followed by one newline. Its file identity differs from the binary ZIP identity. The source ZIP was stored locally with mode 0600 and read back byte for byte. A second V8 identity check verified the complete base64 transfer before publication.

All ten ZIP members were read as data without extracting them. Paths are unique, non-absolute and free of traversal; members are regular and unencrypted. Each member's decompressed size, SHA-256 and Git identity equals the corresponding original saved payload recovered from the job log. Complete reads also completed ZIP CRC checks. The ten members total 157,076 bytes; every original ZIP external mode is regular 0600. The saved JSON bodies, including large decimal stat timestamps, were not reserialized.

The earlier capture correctly recorded that the generic UTF-8 fetch endpoint could not return binary ZIP bytes. A later purpose-built artifact tool completed this missing transport. Both observations remain intact. The signed temporary download URL is deliberately omitted; its stable file reference and the original artifact/server identities are retained.

`acquisition-method-template.py.txt` preserves the executed new data-only acquisition/checking script with only the private URL assignment replaced by an environment lookup. The remaining method, fixed ZIP identity, ten expected member identities and comparisons are unchanged. The acquisition terminal is retained in full. This method does not import or execute any original saved file or repository method.

The original result remains PASS_MODEL_DATA_ONLY: 2,182 cases, 78,769,183 wire bytes and wire SHA-256 d9057052eb8d1f057a1424e1f901619251cac061488be816f2835be49ef4521a. That large wire body was not saved by the original operation; obtaining the ZIP does not manufacture it. The original native, gate and guest call counts are zero. This capture made zero original model, compiler, native or workflow-dispatch calls. It does not provide new wait4-in-ordinary32 coverage, native qualification, or complete kernel acceptance. A full semantic receipt verifier was not invoked during the capture.
