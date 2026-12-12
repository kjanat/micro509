# FOWL extraction vectors

The [upstream manifest and public certificates](https://github.com/davidben/turducken-certs/tree/8e6dc80011170ea3a94558528bd07daabbe5055c/test-vectors)
come from commit `8e6dc80011170ea3a94558528bd07daabbe5055c` (9 December 2026),
referenced by [draft-davidben-lamps-turducken-certs-03, Appendix B](https://www.ietf.org/archive/id/draft-davidben-lamps-turducken-certs-03.html#appendix-B).
See the authors' [license](https://github.com/davidben/turducken-certs/blob/8e6dc80011170ea3a94558528bd07daabbe5055c/LICENSE.md)
and [contribution terms](https://github.com/davidben/turducken-certs/blob/8e6dc80011170ea3a94558528bd07daabbe5055c/CONTRIBUTING.md).

The offline suite reads the 28 outer PEMs and compares extracted DER with
the 12 expected PEMs in manifest order. One of the ten valid cases carries
only ordinary SCTs. The 18 negative cases also expect zero alternates.
The manifest is formatted for this repository. Its upstream SHA-256 is
`084d619db5ea4232718988af4481da81e5d0165ba5ab075b987a2960a015b230`.

To refresh, select a draft revision and matching commit, review the identifiers
and extraction rules, then copy the manifest and just its referenced PEMs.
The guide uses a copy of `cases/basic-mldsa44/outer.pem` at
`site/assets/fixtures/fowl-03.pem`. The generator, private keys and per-case
generator configs are unnecessary for extraction.

## IETF test vector notice

Copyright (c) 2026 IETF Trust and the persons identified as authors of the
code. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, is permitted pursuant to, and subject to the license terms
contained in, the Revised BSD License set forth in Section 4.c of the
IETF Trust’s Legal Provisions Relating to IETF Documents
(https://trustee.ietf.org/license-info).
