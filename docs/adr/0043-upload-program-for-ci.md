# ADR 0043: One upload program for every CI system

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Proposed (2026-12-31). The product owner asked for GitHub, GitLab, Gitea, Forgejo, Jenkins and other CI systems on Linux and Windows |
| Implementation status | Implemented: the program, the action and the release files. Not run on a hosted runner |
| Related | [ADR 0025](0025-automation-users.md), [ADR 0034](0034-direct-project-assessment-integrity.md), [guide](../ci-upload.md) |

## Context

Pipelines upload SBOMs to direct projects over HTTP. Each needs the same care: retries, exit codes, a token that stays out of logs and command lines. CI systems share no plugin format, and their Windows and older Linux agents often have no recent Python.

## Decision

1. `mosa-upload` is one self-contained program in Go, for Linux and Windows on x64 and arm64, using the standard library only. All behaviour is in it.
2. Integrations only fetch and start it. There is one action for GitHub, Gitea and Forgejo. GitLab, Jenkins and other systems use documented steps.
3. The release carries the files and their SHA-256. The builds are reproducible.

## Alternatives

- **A Python script.** Rejected: needs a recent Python on every agent.
- **Python packed into an executable.** Rejected: large files, and separate builds for each system and C library.
- **A native plugin for each CI system.** Rejected: the same logic several times, in several languages.
- **Documented `curl` only.** Kept as a fallback. Retries and exit codes would be written again in each pipeline and shell.

## Consequences

- The repository has a second backend language. Go releases with security fixes need a new build of the program.
- The files are not signed. A pipeline that must not trust the release server pins the SHA-256.

## Confirmation

- Go tests cover settings, retries, refusals, certificates and outputs. A test uploads two releases with one token through the real route, and runs the action's Linux script with a right and a wrong checksum.
- Open: a run on a Windows runner, on GitHub, GitLab, Gitea and Jenkins.
