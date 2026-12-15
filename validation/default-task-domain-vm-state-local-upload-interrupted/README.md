# Interrupted local static evidence upload

The earlier local complete VM-state build returned COMPILED. Its complete 7058136-byte archive was created and reread locally. During its 25-file Git upload the workspace executor became offline. This attempt confirmed only the historical README blob; its command and native-report blobs were checked remotely and were absent. The other 24 files are not represented as delivered. No missing payload is synthesized.

`inventory.json` preserves every planned path, byte length, SHA256 and Git blob identity, together with the one confirmed upload. `historical-description.md` is the exact already-uploaded pre-interruption description; its section describing the intended complete delivery is historical, not a claim that those referenced files exist in this directory or are attached to this commit.

The complete archive SHA256 is `af3dc93dc54e6da9b80df9f58a02599c2985f8abbdd968326e4d690faec182dc`. At this interruption checkpoint the remaining original bytes required workspace recovery before transfer; a later delivery must verify those exact bytes again. The independent complete GitHub static run 49471996844 subsequently succeeded with five producer rebuilds and the identical three subject object identities. Its original API/log/printed receipt are retained separately in `../default-task-domain-vm-state-compile-d5182042/`; this later result does not rewrite the interrupted upload history.

No new compiler, native subject or guest was executed while recording this interruption. Full Linux acceptance remains HOLD.
