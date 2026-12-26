# Checkpoint 244 replay guide

This checkpoint adds the HIA owner/IRQ data gate and qualifies its first ordinary SOURCE run. Read root-result.json for the scopes and row-map.json for complete immutable bodies. The row map resolves each Git identity to a repository path; it also separates canonical files, existing retained objects and newly included evidence.

## Static replay

Use the complete integrity helper e3fce2ddefb4d92e48a816e32f253bef925b810d. Verify every full input's byte count, SHA-256 and Git identity. Build each input object in its index's input_insertion_order and evaluate the pinned pure JavaScript checker. Compare I.canonical(result) against the complete expected body, including every check, not only a count.

| Scope | Index | Function | Checks |
|---|---|---|---:|
| Core author | c4e89ba8ece483f78a025503adde5c3a57166d01 | reviewOwnerIrqEligibility(T,I) | 3247 |
| Core independent | 08a755178fea7171ae733494e6597d351f2924f8 | reviewOwnerIrqBridgeIndependent(T,I) | 10234 |
| Driver author | ad47231f2c4ba9e3d12d016010406c69a3e590ce | reviewOwnerIrqSourceDriver(T,I) | 8898 |
| Driver independent | 125725639bbae3206453ce93e650e210a543a895 | reviewIrqSourceDriverIndependent(T,I) | 23651 |
| Raw reader static | 088e4ce5686a343ccd4e3fabea517eeefca099d1 | reviewOwnerIrqOriginalDataConsumer(U,I) | 12760 |

The independent core index calls its role map inputs; the other indexes use source_identities_by_role. None of these replays runs HIA, Python, native code or a guest.

## Original SOURCE evidence

The root SOURCE qualification 93f0f3a7dddc63908f10a78a60e2dc82eb238bdc binds the one actual process, exact staged bytes, original report, small files, durable process files and two raw-file metadata replies. The actual report checker 594125b163fbfe72eba6cb3bebe7b2900cf88ca0 accepts the pinned consumer/material texts plus the exact report-review input. Its 822 checks and the separate 24 process checks qualify the report and run, while complete raw-data semantics remain pending.

Original captured strings are retained without parsing and reserializing nanosecond integers. Public private-field projection uses helper f0cfdfd1a847e8675155e5630b46c32377364d97; restoration requires the original workspace bindings retained by the operator. Never invent missing original replies or path bindings. The fixture's two upload chunks and atomic commit are represented separately from its complete 26-page readback.

## Boundaries

All782 ordinary calls returned, with162 data-eligible and620 refused inputs. The u32 return is a data status. It is not the callback's physical frame address. Same owner-plan/gate transaction, authentic physical capture, lifetime and exclusive stability, live IRQ state and default-runtime integration remain open. Historical static artifacts retain their creation-time unexecuted scope; the separately added actual SOURCE records are the execution evidence. SOURCE and archival producers are never repeated to replay this checkpoint.
