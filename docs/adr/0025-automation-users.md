# ADR 0025: SBOM upload tokens belong to automation users

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-14, product owner direction) |
| Implementation status | Implemented on the direct-projects branch: the directory flag, the sysadmin token routes, the sign-in refusal and the upload check, and in Settings the automation mark on the User Roles tab and the Upload tokens tab, each with tests. Not checked in a browser. Not deployed. |
| Related | [ADR 0038](0038-project-sbom-modes.md) (direct projects and the `sbom:upload` scope; this ADR replaces the second half of its decision 3), [ADR 0021](0021-user-management.md) (user directory), [ADR 0001](0001-ai-access-through-mcp-and-access-tokens.md) (access tokens) |
| Threat model | [Direct projects and advisory mirror](../threat-model/README.md) |

## Context

A CI pipeline uploads SBOMs to a direct project with an access token that carries an `sbom:upload:<project>` scope ([ADR 0038](0038-project-sbom-modes.md)). Every access token belongs to a user. Until now that user was a person: first anyone, then, after the review of 2026-12-14, a sysadmin or reviewer.

A person as the owner of a pipeline's credential has three problems:

- The token stops working when the person changes role or leaves, and the pipeline fails for a reason nobody in the pipeline can see.
- The upload log names a person who did not upload anything.
- The token sits in the person's own token list, next to tokens that act as that person.

## Decision

1. **A user type for machines.** The user directory (`user_roles.json`) marks a user as an automation user with `"automation": true`. An automation user stands for one pipeline or one group of pipelines, and a sysadmin chooses its name.
2. **No rights of its own.** An automation user is never a reviewer or sysadmin and has no teams; the directory refuses such an entry. The bootstrap sysadmin is never treated as an automation user.
3. **No sign-in.** An identity marked as an automation user is refused at sign-in, and a session that began before the marking ends with it.
4. **A sysadmin holds the keys.** Only a sysadmin, in a browser session, creates, lists and revokes the tokens of an automation user (`/api/settings/automation-tokens`). A token is created for named direct projects that exist. It carries upload scopes and nothing else. [ADR 0034](0034-direct-project-assessment-integrity.md) adds an exact SBOM root key to each grant.
5. **Upload tokens only here.** Nobody creates an `sbom:upload` token for themselves, a sysadmin included. People upload by hand in the browser as before (sysadmin or reviewer).
6. **Checked on every upload.** An upload is accepted when the token is valid, names the project, and its owner is an automation user at that moment. Removing the user from the directory, or unmarking it, stops its tokens without touching them.

## Drivers

- A pipeline's credential must not depend on one person's role.
- A leaked pipeline token must grant uploads to its named projects and nothing else.
- The upload log must name the pipeline.

## Alternatives

- **Tokens owned by a sysadmin or reviewer** (the rule of the 2026-12-14 review). Rejected: the three problems above.
- **Tokens without an owner**, bound to a project only. Rejected: every other part of mosa records a user, and a second kind of credential would need its own listing, revocation and audit.
- **Let an automation user hold `read` and `write` tokens too.** Not decided here. It would let a pipeline or an agent read findings or change assessments under a machine identity. It needs its own decision on what such a token may write.

## Consequences

- An `sbom:upload` token that a person created before this change is refused. A sysadmin creates a new one for an automation user. No released version issued such tokens.
- A sysadmin can lock a person out by marking their identity as an automation user. A sysadmin can already end that person's sessions; the marking is visible in the directory and reversible.
- The name of an automation user shares the namespace of the sign-in identities. If an identity provider issues the same identifier to a person, that person cannot sign in. Choose names an identity provider does not issue, for example with a `ci-` prefix.
- The directory flag is part of `user_roles.json`, so the settings backup and the instance dump carry it. The tokens are carried like every other access token.

## Confirmation

- An entry with `automation` and a reviewer role, a sysadmin grant or teams is refused by the directory validation (test).
- A sign-in as an automation user returns 403 and sets no session cookie; a running session of a newly marked user returns 403 (test).
- A sysadmin creates a token for an automation user and a named direct project, sees it listed, and revokes it; an analyst and a token are refused; a person's token cannot be revoked through these routes (tests).
- A token request for a person, an unknown user or a project that is not a direct project is refused and stores nothing (test).
- `POST /api/settings/tokens` refuses an `sbom:upload` scope for every user (test).
- An upload with a token whose owner is not an automation user is refused with 403 and stores nothing, also when the owner may upload by hand (test).
