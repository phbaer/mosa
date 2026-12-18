---
type: Reference
title: External integration API
description: HTTP API contracts mosa expects from external integrations.
---

# External Integration API Surface

This document defines the external HTTP APIs expected by mosa for the optional integrations.

## Dependency-Track

mosa reads and writes Dependency-Track through `mosa/dt_client.py` with the
API key of `MOSA_DT_API_KEY` (or the user's session). The read that is not
part of loading a project's findings:

- `GET /api/v1/vulnerability/source/{source}/vuln/{vulnId}`
  - Permission `VIEW_PORTFOLIO`. Source and ID are URL-encoded.
  - Read in the background only, for the
    [derived VDR recommendation](cyclonedx-export.md#recommendation).
  - Only `affectedComponents` is kept: `identityType`, `identity`,
    `versionType`, `version`, `versionStartIncluding`,
    `versionStartExcluding`, `versionEndIncluding`, `versionEndExcluding`,
    and the distinct `affectedVersionAttributions[].source`. The
    `components` of other projects and every other field are dropped in the
    client.
  - 404: the vulnerability is unknown; asked again after
    `MOSA_FIXED_VERSIONS_REFRESH_DAYS`.
