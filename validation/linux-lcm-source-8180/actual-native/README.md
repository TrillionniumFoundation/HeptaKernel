# LCM original native result

The unique frozen request `78132fcd9937dff352a66164ef2b745372ee4664` completed in original tool chunk `053a98`, exit 0. The same complete tool response is both the initial and terminal response. It performed exactly one GCC build and one native invocation; both exited 0, stderr was empty, and all original ownership closures were closed without signals or reaped children. No replay, new HIA compilation or guest invocation occurred.

## Actual behavior

The fixture completed 122201 input pairs and 244402 HIA export attempts/returns, with 244402 pinned-Linux comparisons and 244402 independent unsigned128 arithmetic comparisons. It completed 65536 small minimum-multiple checks and 3993154 additions, observed 21608 mathematical overflows, 890 zero-operand pairs, 2 both-zero pairs and 69597 coprime pairs, with at most 54 Euclidean-oracle remainder steps. Every byte of the 336-byte original stdout equals the frozen prediction, including fingerprint `7360f51eadddec1d`.

The original object is 5248 B, identity `e5c62bf20820596f019067dbf1d59099d666643a`. The actual executable is 21208 B, SHA-256 `fe6341726587a7e819ee0f975b408da90de93540fca072d8ff5f26d1202b4006`, calculated binary Git identity `c55ad74eec8f4016da23709d6eb005b9d9c6ad42`. The complete frozen `0130` data helper checked all 3811 linked HIA text bytes and all 672 metadata bytes, the two public-symbol placements, zero object relocations and nonexecutable GNU stack. It did not execute the image.

## Complete original bytes and provenance

`report.json` and `original-native-execution.json` preserve the unmodified original report and complete original tool responses. The four stream files under `original/` preserve every original byte, including the three empty streams. `lcm-native.b64` contains the complete native executable; decode Base64 and verify the above full identity. The raw native binary identity is not claimed to be a separately created or directly reread Git blob. Modes and complete role identities for all six original native output files are in `post-custody.json`.

The original source, compiler and qualification material remains available through the previously published actual-compile 92-member archive and the frozen native plan. The post-run reader checked all 115 preflight file identities/modes unchanged, including the complete original49 qualification and six host tools/two helpers. It counted 126 current physical files and 67987421 bytes before its own output files. Host libraries/SDK are not claimed hermetic.

The original source-only ABI and documentation are retained under `original-source/`; the prior fixture plan and predicted output remain unchanged. Current ABI/doc now bind the real compilation and native results. Full Linux and target-kernel runtime acceptance remain HOLD.
