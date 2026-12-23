# Original f876 compiler failure: independent artifact readback

The original job 158942097035 in run 51436368234, head `f87658708f2ee368b5d2b6bfb87e1f5c5ebc69f9`, failed. Its first compiler returned **2**, with **0 bytes stdout and 0 bytes stderr**. No textual compiler diagnostic exists. The complete 9,160-byte stdin equals published HIA blob `1de5eafa37dec2cf0e469acf5f3150604cfda6a1`.

The first read-only transport attempt failed with HTTPError; its HTTP status code was not recorded and remains unknown. That failure is preserved. The second reader, job `1a2a4d0c4b2-d253-15fe3`, completed with authoritative exit 0 and full 157/0-byte streams. It read all 224 regular ZIP members, checked CRC/SHA-256/Git identities and measured 433,386,856 payload bytes. The largest member is 140,608,808 bytes. ZIP permissions are archive observations, not proof of the producer filesystem modes.

The original ZIP is 18,519,694 bytes, SHA-256 `82870f4e962ba45e0f5131889bb750b58a500d7f078fea5c8be9375f50017762`. It remains durable at the private readback path given in summary.json; large-ZIP Git upload is pending. The index and complete readback report are actual Git objects. Static-link, host and replay reports are absent in the actual archive; no successful native qualification is inferred.

A repeated function-wide SSA definition is independently established by inspecting the full source and pinned compiler rules. It is not a diagnostic emitted by this failed compiler. Candidate repairs have separate static evidence; corrected compilation is still pending.

This evidence increment executes no archived project code, compiler, decoder, gate, library load, native call or guest. Signed transport URLs, private download requests and downloader job directories are excluded. Safe original start/status/full streams remain available in the two command-record files. Root independent review: `b08a61415db93667d0c72d409d472a1ab140cc28`.
