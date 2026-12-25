---
type: Decision
title: "ADR 0042: Access to mosa for assigned users only"
description: Signing in no longer grants access; sysadmins grant it to users or identity provider groups, and existing users keep theirs.
---

# ADR 0042: Access to mosa for assigned users only

[Project overview](../../README.md) · [ADR index](README.md)

| | |
| :--- | :--- |
| Decision status | Accepted (2026-12-22). The product owner wants mosa reachable from the Internet for staff, with access limited to users that administrators decide |
| Implementation status | Implemented. Step 1 of [Delivery](#delivery) (2026-12-22): the access check, pending users, grants by user, blocking, the upgrade grant, `MOSA_ACCESS_MODE` and the access record. Step 2 (2026-12-23): groups from the identity provider (`MOSA_OIDC_GROUPS_CLAIM`) and their grants. See [User management](../configuration.md#who-may-use-mosa) |
| Related | [ADR 0021](0021-user-management.md) (roles and the user directory, which this ADR amends), [ADR 0008](0008-expiring-revocable-session-tokens.md) (sessions), [ADR 0001](0001-ai-access-through-mcp-and-access-tokens.md) (access tokens), [ADR 0025](0025-automation-users.md) (automation users), [ADR 0041](0041-vulnerability-report-intake.md) (the portal, which keeps reporters out of mosa) |
| Threat model | Updated with steps 1 and 2 ([accounts and sessions](../threat-model/README.md)); see [Security](#security) |

## Context

Anyone the identity provider lets sign in becomes a mosa user. The callback in `mosa/auth.py` accepts every subject, records the sign-in, and issues a session. A subject without an entry in the user directory gets the analyst role (`get_user_profile` in `mosa/logic.py`), and an analyst can read every project, assessment and evidence item.

That is acceptable when the provider is a closed company directory and mosa is only on the intranet. It is not when mosa is reachable from the Internet, or when the provider admits more people than should see mosa's data, such as every employee of a large organisation, contractors or guest accounts. Access then depends entirely on how the identity provider is configured, which mosa's administrators may not control.

The portal of [ADR 0041](0041-vulnerability-report-intake.md) keeps reporters out of mosa. This ADR decides who among the provider's users gets in.

## Decision

1. **Signing in no longer grants access.** A user who signs in without a grant gets a session that can only show "Your access is pending" and sign out. Every other route answers 403. The sign-in is recorded as today, so administrators can see who asked.
2. **Sysadmins grant access.** A grant gives a user the analyst or the reviewer role, optionally teams, as the user directory does today. The sysadmin capability stays a separate, explicit grant per user ([ADR 0021](0021-user-management.md)). A user can also be granted in advance, before the first sign-in, by subject.
3. **Groups from the identity provider can grant access.** When a sysadmin names the groups claim (`MOSA_OIDC_GROUPS_CLAIM`, for example `groups`), mosa stores the user's groups at each sign-in. A sysadmin can then map a group to the analyst or the reviewer role. A group can never grant the sysadmin capability. The groups are read at sign-in only, so a change in the provider takes effect at the next sign-in; the session lifetime of [ADR 0008](0008-expiring-revocable-session-tokens.md) bounds the delay.
4. **The effective access is computed on every request** from the current directory, the group mapping and the stored groups, as permissions are today. A user has the highest role any of their grants gives.
5. **A user can be blocked.** A block overrides every grant, including groups. It ends the user's sessions at once and is recorded with who blocked and why. A sysadmin cannot block their own account, and the bootstrap sysadmin (`MOSA_BOOTSTRAP_SYSADMIN`) cannot be blocked, so an operator always has a way back in.
6. **Taking access away takes effect at once.** Removing a grant, a group mapping or blocking a user ends the affected sessions, using the session revocation that exists today.
7. **Access tokens follow their owner.** A personal access token or MCP token works only while its owner has access, checked on every request. Automation users are unchanged: they cannot sign in, and their upload tokens follow [ADR 0025](0025-automation-users.md).
8. **Pending users are visible.** Sysadmins see a list of users waiting for access, with the provider's email and the time of their sign-ins, and can grant or dismiss each. A dismissed user stays pending if they sign in again; repeated sign-ins do not create repeated entries.
9. **Existing users keep their access.** The upgrade grants the analyst role explicitly to every identity that has signed in before, unless the directory already gives it more. Nobody who uses mosa today loses access. Sysadmins can review the list afterwards, sorted by last sign-in.
10. **The old behaviour stays available, on request.** Setting `MOSA_ACCESS_MODE=open` restores today's rule that every signed-in user is an analyst. The default is `assigned`. In `open` mode the System page shows a warning that anyone the identity provider admits can read all data.
11. **Every change is recorded.** Grants, removals, group mappings, blocks and changes of the access mode are recorded with the sysadmin and the time. The record is kept with the user directory and goes into backups with it.

## Drivers

- mosa can be reachable from the Internet without its data depending on how broadly the identity provider admits users.
- No existing user loses access during the upgrade.
- An operator can never lock themselves out.
- Large organisations can grant access by group instead of person by person.

## Alternatives

- **Rely on the identity provider alone**, by restricting which users may sign in to mosa's client. Kept as a recommendation, not as the only control: mosa's administrators often do not administer the provider, and a provider misconfiguration would expose everything. Both together are defence in depth.
- **Keep `open` as the default.** Rejected: an installation becomes safe only when someone remembers to change a setting.
- **Let groups grant the sysadmin capability.** Rejected: whoever can change group membership in the provider could then take over mosa. Sysadmins stay named individually.
- **Read groups on every request from the provider.** Rejected: it would make every request depend on the provider and on a stored refresh token. Reading at sign-in, bounded by the session lifetime, is enough.
- **Migrate without granting existing users.** Rejected: every installation would lose its users at once during an upgrade.

## Security

The first implementation step updates the user and session rows of the [threat model](../threat-model/README.md) and the boundary "browser or MCP client → ingress → mosa". It must cover:

| Threat | Control |
| :--- | :--- |
| Anyone the provider admits reads all data | No access without a grant; `assigned` by default |
| Group membership changed in the provider to gain access | Groups grant analyst or reviewer only, never sysadmin; read at sign-in; a block overrides them |
| Removed user keeps working | Sessions end at once; access checked on every request; tokens follow their owner |
| Operator locked out | Bootstrap sysadmin cannot be blocked; a sysadmin cannot block themselves |
| Flood of pending sign-ins | One entry per identity; sign-in rate limits of the provider and the ingress |
| `open` mode left on by mistake | Warning on the System page; recorded when changed |

## Consequences

- New users must ask an administrator before they can work. Installations that want everyone in can map a group that contains everyone, or set `open`.
- Sysadmins get a new recurring task: handling pending users. The list keeps it visible.
- Group-based access depends on the provider sending the claim in the identity token or the userinfo response. Providers name and format the claim differently; the documentation lists the setting for common providers.
- After the upgrade the directory names every user who has ever signed in. Pruning it is left to sysadmins.
- The end-to-end tests and the development sign-in need a granted test user.

## Delivery

1. The access check, pending users, grants by user, blocking, the migration, the `open` mode and the audit record. Implemented.
2. Groups from the identity provider and their mapping. Implemented.

How step 1 is built:

- A grant is an entry in the user directory (`user_roles.json`), as roles were before. A block is kept apart from it, in the identity database: the directory editor rewrites entries field by field, and a block stored there could be dropped by an unrelated edit.
- The upgrade grant writes an `upgrade_grant` entry to the access record, and that entry is its marker. A restored dump of an older release carries no such entry, so its users are granted again after the restore; a dump of this release carries it, so a restore does not grant users a sysadmin removed.
- Dismissing a waiting user is not in instance backups: after a restore the dismissed users are listed again.
- `/auth/me` is the only route a signed-in user without access reaches. It answers `{"username": …, "access": "pending"}` or `"blocked"`, and nothing else about them or mosa. Other routes answer 403 with the header `X-Mosa-Access`, which the browser uses to show the pending page when access ends while a page is open.

How step 2 is built:

- The groups are stored per user in the identity database (`sso_user_groups`) and replaced at each sign-in; a sign-in that carries no groups claim leaves the user without groups. A group grant is a row of `access_group_grants`, apart from `user_roles.json`, for the same reason as a block.
- `MOSA_OIDC_GROUPS_CLAIM` switches the whole step: unset, the callback reads no groups and no group grants anyone, but stored groups and grants are kept.
- The claim is read from the identity token, and from UserInfo only when the token lacks it. Values are matched exactly as sent; at most 1,000 groups of up to 256 characters are stored per user.
- The role check (`get_user_profile`) takes the higher of the directory role and the group role; the sysadmin capability and teams come from the directory only.
- Removing a group's grant ends, in the same transaction, the sessions of members that no directory entry, other granted group or block already decides about. A changed role takes effect on the next request without ending sessions, as for a directory entry.
- A group's entries in the access record use the subject `group:<name>`.

## Confirmation

- A user without a grant can sign in, sees the pending page, and gets 403 from every other route, tested against the list of all registered routes.
- A user granted by group alone gets the mapped role; a block overrides it; no group grants sysadmin.
- Removing a grant or blocking a user ends the user's sessions, and their access tokens fail on the next request.
- After the migration, every identity that had signed in before has at least the access it had.
- The bootstrap sysadmin cannot be blocked, and a sysadmin cannot block themselves.
- With `MOSA_ACCESS_MODE=open`, the behaviour matches today's, and the System page shows the warning.
