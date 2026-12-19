# Complete original stack object and disassembly, recovered as data

The new fixed data reader ran once and completed with exit 0 (terminal `603628`), with empty stderr. It recovered the exact original stack object and original disassembler output from the already published evidence archive. No archived script, disassembler, analyzer, compiler, object, target, or guest was executed.

The fixed archive input is `dea3d9a9d1526c0690ffb32007ef43eddf702b6a`: one 185,981-byte base64 part. Before parsing any member, the reader verified the full base64 identities, decoded the exact 139,485-byte gzip, checked its complete stream and gzip CRC, and verified all 983,040 uncompressed tar bytes. It then verified all 15 regular members and their complete byte/SHA-256/Git identities, totaling 969,886 member bytes. Only after that complete pass did it create the selected private data copies.

| Original data | Bytes | Git identity |
| --- | ---: | --- |
| Original object bytes | 73,120 | `8bf6013c3dcbc8e5db53f79d1e816caa570f180c` |
| Original complete disassembly text | 656,037 | `7ff647b8a6260fb63f47725ada246aca29d72e99` |
| Base64 encoding of the original object, followed by one LF | 97,497 | `9f4580ae6a0c68eef4a85c81b97096b7033e095e` |

The object SHA-256 is `e940a498c0ec37bfcd4875f2ab25d9e08d6bdac2770fa255b83653571c69a4a4`. The disassembly SHA-256 is `d5b3a2b55b23eeac6e7a8f148c3985fc69b654cc0c24f8e4985b52a769018cb4`. The new report binds both original data files, the base64 copy, every archived member, and the new reader source.

The first attempt to materialize the fixed inputs exceeded the operating system's command-argument limit and was rejected before process creation. It did not invoke the reader or write task files. That failure is retained. Bounded fixed-text chunks then materialized the inputs successfully; the data reader itself was invoked only once. All selected output files were created with mode 0600 and read back completely. Independent chunked reads subsequently recovered the complete disassembly and object base64 into the tool workspace and rechecked their whole SHA-256 values before immutable Git publication.

This result only establishes custody of original bytes. It supplies neither a newly compiled object nor a new stack analysis. The prior stack bound remains tied to the exact prior object and its declared synchronous, nonnested, non-aliasing model. Any proposed new object requires its own complete byte relationship and call-graph analysis.
