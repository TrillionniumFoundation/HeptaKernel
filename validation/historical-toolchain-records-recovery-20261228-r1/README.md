# Exact historical toolchain records retained after missing-file discovery

Three original Disjoint qualification inputs were absent from the shared profile directory after the previously completed native campaigns. Their exact bytes were recovered from the already-published [binary-search evidence archive](../native-linux-bsearch-words-v1-20261228/evidence.tar.xz) into a separate historical-record directory.

| Record | Bytes | SHA-256 |
| --- | ---: | --- |
| Disjoint bootstrap report | 140601 | 1141a18ed1230d2eaff0789c39849236bbb40e1774f1ed4e54230563004959a2 |
| Candidate seed HIA | 579027 | 607476d702901ebc6498886afa8a3ebbcb8dee56fd4c7f5380b3727d504a9cce |
| Candidate successor HIA | 579037 | 71bb6645ba616342b3c11e69f50a89a9e01ecb7fb6ef2a42053d4af47323ab53 |

The fixed archive has 5328852 bytes and SHA-256 337415664e0c9b6003502bc64eabe7b0582530fe2fc0c32bbb78aa4cfd7e108d. Each copied payload was checked against its manifest size, SHA-256 and Git blob, then read back in full. The three original records remain available as content-addressed members of that archive.

The eight shared toolchain input paths were observed before and after copying. Five compiler executables retained their original bytes and filesystem identities; the three missing original paths remained absent. The operation therefore preserves historical records without repairing the shared compiler installation. Current builds or saved replays that require those exact original paths remain blocked by missing inputs. The evidence does not identify who or what removed them.

The recorded job is 1a2c176029a-49c7-14db6: authoritative exit 0, complete 357-byte stdout and empty stderr. Compiler invocations, HIA target calls and guest calls are all zero. Previously platform-stopped work remains stopped.

[receipt.json](receipt.json) is the exact recovery record. [producer.py](producer.py) is the exact Python copier that ran, with constants binding the historical workspace and archive; it is retained as operation evidence. [terminal-observations.json](terminal-observations.json) records the independent root status and raw stream observations. The original launch request is not included in that addendum.

This publication adds no native qualification calls and changes no runtime or whole-Linux acceptance flag.
