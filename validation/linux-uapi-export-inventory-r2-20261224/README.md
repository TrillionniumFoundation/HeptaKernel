# Cumulative actual UAPI export inventory, revision 2

Exact original preserved five + four real UAPI target export requests
rejoined, with 9 requests / 8 physical architecture directories, 9,074
installed path memberships, 1,086 distinct installed paths, 1,250 distinct
actual installed contents, 43 distinct generated input contents and 1,207
physical source paths. 988 installed paths are present in every request;
42 paths actually carry more than one content hash across requests.
These are bounded original export/target consumption results, not syscall
execution or complete runtime ABI.

Replay the exact aggregate:
`python3 validation/linux-uapi-export-inventory-r2-20261224/replay.py`.
