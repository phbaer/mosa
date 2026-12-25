---
type: Decision
title: 'ADR 0021: Independent administration and review permissions'
description: Separating system administration from assessment review and recording team defaults.
---

# Independent administration and assessment review permissions

**Status** Accepted. Implemented on the user management branch. Amended by [ADR 0042](0042-access-for-assigned-users-only.md): signing in no longer grants the analyst role; a user needs an entry in the directory or a granted group from the identity provider.

Reviewers previously approved assessments and controlled workspace configuration.
Operators need to delegate each responsibility independently. Team members also
need a useful initial backlog when several teams share a project.

Keep authentication in OIDC. Extend the existing subject-to-role directory with
an independent administration grant and optional team names. A role hierarchy
would grant approval rights to every administrator. Instead, the backend resolves
each permission from the current configuration on each request. An operator
can bootstrap or recover administration through the deployment environment.

A successful SSO callback records the subject, provider-supplied email and
sign-in timestamps in the identity database. mosa associates assignments
by subject so changing an email cannot transfer permissions. Administrators
can assign users on their first login or configure a subject in advance.
Instance backups include the identity records independently of access tokens.

Team membership supplies a removable filter. Explicit filter links and saved
defaults take precedence and users can still collaborate across teams.
The existing settings backup carries the directory. Existing named reviewers
retain review access. Deployments relying on implicit review access must assign
reviewers during upgrade. See [User management](../configuration.md#user-management).

The authorization tests exercise independent grants and concurrent editor updates.
Browser tests cover assignment and filter precedence.
