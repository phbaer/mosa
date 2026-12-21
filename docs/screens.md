---
type: Guide
title: Screen guide
description: Walkthroughs of the mosa screens, from project navigation to assessment and administration.
---

# mosa Screen Guide

This guide describes the application screens covered by the documentation screenshot set. Regenerate both theme sets from the repository root with:

```bash
cd frontend
npm run test:ui:docs
MOSA_DOCS_THEME=light npm run test:ui:docs
```

The capture flow uses mocked API fixtures and Chromium for consistent screenshot sets. Dark images are in `screenshots/`; matching light images are in `screenshots/light/`. Project examples explicitly select every status; without a filter in the URL a reviewer starts on Awaiting review, an analyst on Needs my assessment.

## Entry And Project Navigation

### Login

![Login](screenshots/login.png)

The login screen offers the SSO entry point used before mosa loads project data. Its appearance switch chooses light or dark mode and remembers the choice in this browser. The same switch is available in the app header.

### About mosa

![About mosa dialog](screenshots/about-mosa.png)

**About mosa** in the top-right account menu opens a two-tab dialog. **About** shows the current version and build, reviewer backend runtime, project and source links, backend and frontend SBOM downloads, Melo, and the ecosystem illustration; **What's new** browses release notes. Upgrade notices open directly on the What's new tab. The dialog follows the active light or dark theme.

### What's New

After an upgrade, mosa shows what changed since the version the signed-in user
last saw, once per user and browser:

- **A new major version** (for example 1.x to 2.0.0, or to one of its
  pre-releases) opens a large dialog. Changes that need action come first, with
  their note; then what is new and what is faster; fixes are folded.
- **A minor or patch upgrade** opens a small dialog with the five most
  important entries and **Show all**.
- A first visit shows nothing, and an upgrade without changes for users is
  remembered silently.

The **What's new** tab in About opens a list of every release of the build. The
top-right account menu also contains appearance preferences, a language selector,
settings, statistics, reviewer bulk actions, the role view switch, and sign out.
The interface supports English (UK), German, French and Spanish. It starts with a
supported browser language and saves manual choices in the browser.
Appearance defaults to **System**, following the operating
system's preference until Light or Dark is chosen. The application footer has
been removed.
The entries come from the commit history: new features, fixes, speed-ups and
breaking changes, each with its area and a link to its pull request; chores,
CI, tests, documentation, refactoring and dependency updates are left out
(`GET /api/changelog`, `releases`; `mosa/release_notes.py`). What a user saw
is kept in the browser's local storage, per user.

A release may also include a hand-written highlight post with screenshots,
shown above the automatic entries for that release. Posts are optional and
versioned; without one, the dialog shows only the generated change list. See
[release highlight authoring](development.md#release-notes).

### Dashboard

![Dashboard](screenshots/dashboard.png)

The dashboard keeps project search and the optional CVE field together above the results. Projects are grouped by classifier. Open a project by its name, or enter a CVE first to open that finding in the project you select. Each card shows its versions. Reviewers also have Threat Model and archive export actions in the card footer.

### Project Review

![Project review](screenshots/project-view.png)

Select a vulnerability to read its saved assessments, review supporting evidence, or update its decision. On desktop the filtered backlog stays on the left. Selecting a team also scopes the finding’s evidence and assessment editor.

Filters can be changed during the initial load. The list refreshes with the latest selection once that load finishes.

### Filters

![Filter sidebar](screenshots/filter-sidebar.png)

The filter sidebar shows the controls most reviews use. Open **More filters** for additional criteria, including reopened approvals.

- **Quick views** at the top: **Needs my assessment** (Open or Incomplete; with teams selected, their assessment is missing), **Awaiting review**, **Conflicting** (any conflict reason), **New findings** and **All**. A quick view sets the status part of the selection (status, awaiting review, conflict reasons, new findings, the selected teams' assessment) and keeps search, teams, versions and More filters. The one in effect is highlighted; otherwise the line under it says Custom selection.
- **Team** with **Their assessment** (Any, Not recorded, Recorded), compact multi-selects for **Status**, **Flags** (including **MCP assessments**) and **Analysis state**, **Project versions**, **Cutoff**, and the sort order.
- **Cutoff**: the date, **Published (premarket)** or **First attributed (postmarket)**, with an info button that explains each purpose according to the FDA guidance and that a cutoff is a planning aid, not a compliance boundary; then On or before / After or Between dates. Single cutoffs also have rolling presets (7, 14, 28 days ago). A range includes both start and end dates. The count beside it says how many vulnerabilities the cutoff keeps; a line below says how many are listed only because a finding has no date on the basis. In the detail, findings outside a selected range or after a single cutoff are marked. See [Review workflows](review-workflows.md#cutoff).
- Every option shows how many vulnerabilities it would list with the other filters as they are.
- Every active filter is a chip under the search field, labelled like its sidebar section, with × to remove it. **Reset** (toolbar) and **Reset filters** (sidebar) go back to the default view, else the role's defaults; both are available only when something differs from it.

![Cutoff with the purpose of each date](screenshots/cutoff-help.png)

![Saved views](screenshots/saved-views.png)

**Views** in the sidebar header lists my views and the shared ones; choosing one applies it, the star makes it my default for the project, and the icons copy its short link `/v/<code>`, update it with the current filters, rename, share (reviewers) or delete it. **Copy link** copies the full URL of the current filters. Below, the current filters are saved under a name, for this project or all projects (reviewers: shared with everyone); the footer shows the default in effect, my default for all projects, and for reviewers the role defaults. See [Saved views and short links](review-workflows.md#saved-views-and-short-links).

![Awaiting review](screenshots/filter-awaiting-review.png)

Reviewers start on **Awaiting review**. It lists every vulnerability with an assessment that was submitted for review and is not approved yet: Ready for approval, a team's submission while other teams are still open (Incomplete), a conflicting submission, and proposals saved pending review (carried-over assessments, agents' drafts). The Status menu shows the count for each status; picking Ready for approval narrows it to what can be approved now. See [Review workflows](review-workflows.md#awaiting-review).

![More filters](screenshots/filter-sidebar-more.png)

**More filters** includes **Reopened after approval**, **Reopening reason**, conflict reasons, new findings, the CVSS toggles (not rescored, version mismatch), original severity, SSVC priority, KEV/CISA evidence and dependency; its summary says how many of them are set.

![Filter drawer](screenshots/filter-drawer.png)

Below 1280px in the findings list the same panel opens as a drawer from **Filters** in the toolbar.

### Stable List

Selecting a vulnerability, from the list or through a link, neither reloads the list nor moves it; when the detail pane opens and narrows the list, the clicked row stays where it was.

A save, an approval, a reload of one vulnerability or new exploitation evidence asks for the list again in place: the loaded rows stay, and the scroll position with them. The selected vulnerability keeps its place on screen, even when the sort moved it. When it left the list (an approved one no longer awaits review), the next vulnerability that is still listed is selected and opened at the same place, else the previous one; so approving through Awaiting review goes from item to item without scrolling. An unsaved edit in the open card still asks first. Screen readers hear which vulnerability was selected and why. Changing filters or sort starts at the top when the result window changes. An identical result window keeps its scroll position.

Opening a vulnerability looks its exploitation evidence up; the list asks again only when that changed what it shows (the row's evidence, or, with an evidence filter, which vulnerabilities match).

### Lifecycle Badges

![Lifecycle badges](screenshots/lifecycle-badges.png)

The lifecycle view shows Open, Incomplete, Conflicting, Ready for approval, and Assessed categories ([definitions](assessment-model.md#lifecycle-decision-table)), alongside rescored CVSS values.
Completed cards have a green folded corner with a checkmark at the top right. **Assessed**
uses the standard status format in the list and expanded header.
The calendar icon marks publication; the box icon marks first detection in the
project. The list shows ages. Hover for the full date and its meaning. Dates,
total findings (with new findings inline), and affected versions group at the
right of the team-tag footer. The detected date follows the visible findings. The selected card has one uniform frame around its entire
edge, using the active theme's action colour.

## SBOM Hierarchy

The project header links to **SBOM hierarchy** (`/project/<name>/sbom`). It shows
the dependency tree of one project version's BOM, chosen from the version list
of the project. Each component sits under the parent that reached it first, at
its shortest distance from the project root.

The tree sits in a frosted box. It opens with the first two levels shown; **Show**
sets how many levels are visible, or all of them. A branch can still be folded or
unfolded on its own. A component with more than one parent shows how many others
depend on it.

The search field filters the tree by name, version, package URL or ref. The filter
applies after a short pause in typing, and a spinner shows while it is pending. The result
keeps each match and the components above it, so the path to every match stays
visible. While a search is active, folding does not apply.

A component on a finding card has a **hierarchy** link next to its chains. It opens
the SBOM view on that finding's version with the component name in the search.
The page has a **Back to <project>** link at the top.

Components the root cannot reach are listed below the tree and are filtered by the
same search. A BOM without a root component shows no tree. The page lists every
component; nothing is cut off. The tree comes from
`GET /api/project/{project_uuid}/sbom-hierarchy`.

## Vulnerability Review Details

The **Changes requested** quick view and status toggle isolate open reviewer
requests. **History** in the project toolbar reopens recently viewed or
changed vulnerabilities without changing the list filters; **Changes only**
helps locate saved assessments that need correction.

### Vulnerability Card Context

**Where it was found** keeps wide version matrices inside a keyboard-focusable
scroll region. Component names stay fixed when scrolling across versions;
version headers stay fixed when scrolling down through many components.
The same bounds apply to narrow and wide layouts.

![Vulnerability card overview](screenshots/vuln-card-overview.png)

Opening a finding shows Context beside the filtered backlog on desktop. **Decision and rationale** lists saved Global and team assessments with their full text. Distinct saved rationales across findings carry location labels. The complete advisory follows. **Affected scope** shows components, project versions and team coverage. **Approval record** names recorded approvers. These sections stack on a phone.

**Needs attention** lists each issue on its own unnumbered row. Change requests and blockers appear first, followed by review items and draft changes. A reopened assessment shows its cause, who made the change and when, where recorded. **Review Global decision** opens the editor. **Inspect finding locations** opens the component matrix, dependency chains, mapping sources and stored assessment evidence.

Dependency graphs keep components at a fixed readable size inside a scrollable
viewport capped at 320 px high and the available width. Long component names wrap
to two lines and shorten with an ellipsis; hovering a node reveals its full name
and teams. Component boxes share dimensions, and merged branches keep their nodes
apart. Horizontal and vertical scrolling preserve readability on narrow screens.

The team-mapped component list initially shows four components and up to three
component versions/product contexts each. Expand an entry for every version,
or show all components in its bounded scroll area. The assessment tables
comma-group product versions for the same component version and decision;
component versions share a row only when their complete release coverage and
assessment agree. Different coverage and decisions remain separate.

### Assessment Tab

Resizing the review workspace preserves the selected team and unsaved fields.
**Components** groups [reported components](assessment-model.md) by product version.
Each marker shows the selected team's saved decision or **Not assessed**.
Global shows all teams' findings. Open **Context** for the saved Global decision
and rationale.

![Assessment tab of a team](screenshots/vuln-card-team-assessment.png)

The Assessment editor is headed by the current team or Global scope. Its selector, decision and rationale share one section. Changing scope restores that scope's draft. The [team overview](#team-overview) sits beside the Global editor. Below the decision, **Show generated text** (reviewers, collapsed) shows the stored text read-only with **Copy**; it is generated from the fields and is what is exported, so it is not editable. **More** → **Clean up assessment…** opens the [cleanup](#assessment-cleanup); **More** → **Clear assessment…** in the action bar clears the open team's or the Global assessment, or the whole of it (see [Review workflows](review-workflows.md)), after a confirmation naming the findings, components and versions.

For a saved decision, the clear button in the selected editor and the
**Not Set** option both open the scoped confirmation.

![Clear assessment](screenshots/clear-assessment.png) While something required is missing, **Needs attention** lists the missing fields ("Still needed to submit: analysis details"); the Submit button is enabled once nothing is missing. The CWE and the fix advice are the ones Dependency-Track serves with the finding (`cwes`, `recommendation` of each grouped vulnerability).

### Team Overview

![Team overview on the Global assessment](screenshots/team-overview.png)

**Team decisions** shows each team’s decision and review status. Select a row to see justification, rationale and components on the team tab. Your Global draft is preserved. **Copy to Global draft** copies the decision and justification while preserving the reviewer’s rationale. Unsaved edits and disagreements are marked. The former team count opens **Stored assessments**.

### Assessment Workspace

![Assessment workspace](screenshots/assessment-workspace.png)

| Available width | Review layout |
| --- | --- |
| Below 1200px | The finding fills the review area. **Back to findings** restores the filtered list and its scroll position. |
| From 1200px | The filtered backlog remains visible on the left. Each selectable row shows vulnerability ID, component, status and severity. |
| From 1440px | Filtered statistics appear on the right of the findings list and stay visible alongside the backlog and selected finding during review. |

**Previous** and **Next** follow the current filtered order. **Context** opens first.
Switching among **Assessment**, **Code Evidence**, and **History** keeps the draft.
**Remove** under supporting evidence edits the selection for the current
assessment. Save to record that removal without editing the rationale.
Discard restores the saved selection. The evidence record remains available.
**History** loads the revision timeline with earlier approvers and recorded
withdrawal reasons.

In the screenshot fixture, an analyst revised EdgeTeam’s rationale for
`CVE-2024-3001` after approval. **Needs attention** names the previous
approver and dates the change.

![EdgeTeam’s reopened gateway assessment in the review workspace](screenshots/assessment-workspace-approval.png)

### Ready For Approval

![Vulnerability ready for approval](screenshots/assignee-chips-approve.png)

Cards distinguish **Ready for approval** from **Awaiting review**. Reviewer
actions and individual assignees are in the Assessment form.

### Assignee Filter

![Assignee filter](screenshots/assignee-filter.png)

The `assignee:` search token (URL parameter `assignee`) narrows the project view to vulnerabilities assigned to a specific user.

### User Assignment Form

![User assignment form](screenshots/user-assignment-form.png)

The expanded assessment form supports assigning users with known-user suggestions.

### Decision and ticket reference

![Global decision with a team ticket and an additional reference](screenshots/vuln-card-review-context.png)

Analysts and reviewers see **Ticket reference** for every decision. The ticket field stays beside the decision, or immediately below it on small screens. **Not Affected** shows **Justification** on the next row. In Global, **Response** sits to its right or stacks below it on narrow screens. The [ticket setting](configuration.md#assessment-tickets) controls which decisions require a reference.

Press **Enter**, type a comma or leave the field to turn a ticket into a tag.
Pasting a comma-separated list adds multiple tags. Select **×** to remove a
ticket, or press **Backspace** in an empty input to remove the last editable tag.

Global shows each team ticket once as a locked tag. Hover over the tag to
see its owners. Edit the ticket on the owning team’s tab. Use **+ Add**
to enter a separate Global reference. Team tickets can satisfy the
[Global requirement](configuration.md#assessment-tickets).

The submission dialog lists decisions and ticket references by team, with rationale available on demand. With a Team filter, analysts see only that team's subview ("Other teams are hidden by the team filter"); reviewers start focused on it and can explicitly reveal Global and all-team controls with **Show all teams**. The reviewer-only Global subview shows the team overview with the worst effective state across team decisions, and also contains CVSS and rescoring, after the decision fields, so the score and assessment can be evaluated together.

### Conflicting Assessment

![Conflicting assessment](screenshots/inconsistent-assessment.png)

**Needs attention** identifies contradictory decisions and how many findings differ. A conflict arises when the same team has contradictory assessments or the findings disagree on a shared field. **Show differences** opens the per-finding comparison. **Clean up…** previews applying one saved version or clearing stray records. Reviewers see **Repair…** when a rule-based repair applies. [Assessment model](assessment-model.md#vulnerabilities-and-assessments)

![Repair one vulnerability](screenshots/vulnerability-repair.png)

The dialog is the [Bulk Changes](#bulk-changes-dialog) preview of Repair Assessments for this vulnerability only, with the same per-finding detail, the new-findings checkbox and one Apply; afterwards the card shows the repaired assessment in place.

### Assessment Cleanup

![Assessment cleanup](screenshots/assessment-cleanup.png)

When a rule-based repair would make the findings agree, the cleanup says so above the versions, with **Repair instead…**. The cleanup lists the versions of the assessment (A is the most common) with their findings, state, teams and the fields in which they differ, including the SSVC record. Keep one, tick the findings to change (by default those not on the kept version), choose the whole assessment, the Global one or a team's (teams the mapping does not know, or only as an alias, are marked), and use the kept version or clear it. **Preview** lists per finding what changes; **Save** writes exactly that, as new revisions exported to Dependency-Track. See [Cleaning up an inconsistent assessment](import-export.md#cleaning-up-an-inconsistent-assessment).

### Differences Between Findings

![Differences between findings](screenshots/assessment-differences.png)

When findings carry different assessments, each one has a letter in the matrix and "Show differences" compares them field by field. The card shows a warning ("Why this is inconsistent") only when the differences make the vulnerability inconsistent; differences that are expected, such as version-specific parts, get a neutral note ("Assessments differ between findings"). A version with its own assessment (a [version override](assessment-model.md#scopes-and-lifecycle)) carries "override: <label>" under its column header, and the card lists the overrides above the banner, with "pending approval" until a reviewer approves.

### Rescored CVSS

![Rescored CVSS](screenshots/rescored-cvss.png)

Cards align **Status**, **Effective verdict**, **Flags**, **Original severity**,
and **Current severity** in stable columns with thin vertical dividers. Flags
hold workflow signals such as Needs analysis and Review needed, separately from
lifecycle status, and include the CISA KEV indicator. The two severity fields
compare original and current scores directly in both list and expanded views.
Both use the full severity colour and one decimal place. Hover either value for
its meaning; a pencil icon marks a rescore. Without a rescore, current repeats
the original value. Missing scores remain **—**, rather than becoming zero.

The DTVP-style labelled rail at the left follows saved rescore, including zero
(Info), with original severity as the fallback. An unsaved rescore previews in
the Current severity field with an unsaved-draft notice; the rail keeps the
saved severity. The effective verdict keeps its own colour. In compact cards,
status, verdict, and original severity share the first row; flags and current
severity sit below, keeping the severity values vertically aligned. Team tags
stay at the footer's left, while dates, findings, and versions group at right.

### Global Review CVSS And Rescoring

![Global review CVSS and rescoring](screenshots/vuln-card-cvss-rescoring.png)

The Global editor places CVSS and SSVC side by side when each tool has at least 26rem plus space between them. On narrower panes SSVC follows CVSS. The CVSS tool includes the vector editor, visual calculator, current vector comparison. The comparison lists each vector (original and rescored) on its own line with its score, breaking a long vector after a "/", and below it one small table per metric group (Exploitability, Impact, and the groups the vectors use), which wrap onto the next line in a narrow column instead of being cut off.

### CVSS Calculator

![CVSS calculator](screenshots/cvss-calculator.png)

The CVSS modal provides an interactive vector editor for contextual score adjustments.

### Bulk Changes Dialog

![Bulk Changes dialog](screenshots/bulk-sync-modal.png)

The Bulk Changes dialog previews the selected workflow before applying it in one action. The scope line above the workflows chooses **Whole project** (all versions, no list filters; the default while the list shows only its role default) or **Current list** (the list's filters, named as its chips). Repair Assessments labels each applicable repair per vulnerability; where a new version added findings, the row states their number and offers a checkbox to synchronize them as well; **New findings** in the Select row ticks it for every vulnerability at once and selects them ([New findings](review-workflows.md#new-findings)). Restore Team Assessments From Export first asks for a Dependency-Track export, shows the uploaded file (tool, project, export time, start of its SHA-256), and then lists per vulnerability the team assessments it would add as historical blocks, with the entries it could not match.

### Conflict Resolution

![Conflict resolution](screenshots/conflict-resolution.png)

The conflict dialog appears when Dependency-Track changed the underlying analysis while a reviewer was editing; it compares the current server state with the pending change.

## Statistics

### Statistics Page

![Statistics page](screenshots/statistics.png)

The statistics page summarizes severity and state trends across project versions. Its exploitation section counts the groups CISA KEV lists (with their findings and those that also have an EPSS score of 0.1 or more), shows the EPSS distribution, an exploit prediction grid that crosses each group's CVSS base score (rows, in whole-point bands) with its EPSS probability (columns: below 1%, 1–10%, 10–50%, 50% and above, unscored), counts the groups in each cell, and marks the KEV-listed ones; the top-right corner holds the groups that are both severe and likely to be exploited, and reports whether each source is current, stale, not loaded or unavailable.

### Statistics Sidebar

![Statistics sidebar](screenshots/statistics-sidebar.png)

Statistics follow the current filters. They show dependency counts, severity and analysis distributions, and open and assessed counts by team or group. Below 1440px, open **Statistics** in the review toolbar or **Filters → Results** from the findings list.

## Configuration And Archives

### Settings

![Settings](screenshots/settings.png)

Settings opens on **Team Mapping** for system administrators; see [Settings Team Mapping](#settings-team-mapping).

Every user can open Settings for the **Access Tokens** tab, which creates and revokes personal tokens for AI agents and scripts and lists the changes made with them; see [AI and API access](ai-access.md). System administrators manage user assignments and workspace configuration. Reviewers have access to Archives, Runtime and **Export**, which lists the assessments that have not reached Dependency-Track, shows why an export is failing, and exports or discards entries on request; see [Import and export](import-export.md).

In **Team Groups**, search by group name, direct team, or nested group. Each dropdown summarizes the selected members. Open the direct-team or nested-group dropdown and check the members to include. It stays open for multiple selections and offers search for six or more choices. **User Roles** lists people who have signed in through SSO and lets administrators find them by email or subject. The visible directory checks for new SSO sign-ins every 15 seconds and when you return to the tab, preserving unsaved edits. Combine role, team and sign-in status filters to narrow the directory. Users appear under **OIDC-managed users** after their first SSO sign-in. Manually entered users awaiting that sign-in appear under **Preconfigured users**. Each heading counts the matching users. Wider screens show multiple users per row. Each card leads with the user ID. An SSO email, when available, appears on its own line above teams and last sign-in. A lock beside **SSO** marks an identity managed by the sign-in provider. Use the pencil to edit a user ID before its first sign-in. Blue search icons identify analysts, green check badges identify reviewers, and a purple shield marks administrator access. It uses the same picker for team assignments and vertical role buttons. Click the reviewer badge to grant or remove review rights and the shield to toggle administrator access independently. The operator-granted shield is locked. Use **Save Changes** to apply edits.

In **Rescore Rules**, choose an assessment state and CVSS version. Each row sets one metric when that state triggers rescoring. Choose a value by name, remove an override with ×, or use **Add metric** to define another. Other states and versions keep their settings. **Raw JSON editor** exposes the complete document, including custom metric definitions and relationships. Administrators can also upload a rules file.

### Settings Team Mapping

![Settings team mapping](screenshots/settings.png)

The editor works on the mapping organised by team ([ADR 0012](adr/0012-team-centric-mapping.md); format and rules in [Team mapping](assessment-model.md#team-mapping)) and on the [mapping report](assessment-model.md#team-mapping-report), which the server builds in the background from the stored BOMs and findings. One sentence says what the screen is for; the **?** next to the title opens the entry syntax. The status line says when the report was built, that it is out of date and being rebuilt (the previous one stays visible), or that it failed; **Rebuild** (or **Try again**) builds it again. While the report is missing, the numbers show "–" rather than 0.

The overview shows four numbers, each opening its view: **Unowned findings** (on the catch-all, with "→ N after saving" once the draft changes it), **Owned by a team** (the share of findings), **Errors** (they block saving) and **Warnings**. Below it one view is shown at a time; the tabs follow the ARIA tabs pattern (arrow keys switch).

- **Unowned** (the default) lists the project roots and topmost components above the findings on the catch-all across all projects, by unowned findings, with projects, versions and a suggested entry and why. A row the draft already gives to a team says so.
- **Projects** lists the projects by unowned findings with their owned share, and opens on the one with the most. Picking a project shows the BOM tree of a version, loaded one level at a time, with each component's owner and why (own entry, inherited, the project, the catch-all; an icon and border tell them apart, not colour alone), its findings and those unowned. With unsaved changes the tree shows the draft's owners and marks a changed owner "was …". Components no dependency links to are listed under the root as unlinked (flat BOMs). The tree is an ARIA tree: one tab stop, arrow keys move, open and close, Home and End jump, Space or Enter (or a click) picks a component; **Assign the whole project…** picks the project.
- Picking opens **Assign … to a team**: each pick with its suggested entry (the project for a root as `project::<project>`, the package its purl names, `group:name`, or `project:<project>::<name>` for a generic name), editable, and what it owns in words. The team is a combobox of the existing teams, found by name or former name, with **Create team …** for a new name. The effect (how many findings change owner, from which team to which, in which projects, against the saved mapping) is previewed as the draft changes. **Add to …** puts the entries into the team; a confirmation offers **Undo**, and the tree and the overview update.
- **Teams** shows a collapsible card per team with its aliases, projects and component entries; search, a project filter and **Flagged entries only** narrow them. Each entry shows the components and projects it matches, the findings it owns and its flags; clicking it opens the projects view with its matches highlighted. Projects are added from the Dependency-Track project names, components with an autocomplete of stored names, groups and purls, and a live preview of what the typed entry matches and which more specific entries would win.
- **Checks** groups the problems of the draft by kind, errors first, then by the findings concerned. Errors block saving: an entry, project or the catch-all under two teams (fix: **Keep in …**), invalid entries (fix: **Remove entry**), alias clashes. Warnings do not: projects with unowned findings (**Assign project…**), near-duplicates given to different teams such as `VPStatsApp` and `vp-stats-app` (fix: **… owns all**), duplicates up to case or form (fix: keep one), entries that never win and stale entries that match no stored component (fix: **Remove entry**), broad entries, and what converting an older file could not keep. Every item also jumps to its team, entry or project.
- **Raw JSON** shows the draft as JSON, editable and checked the same way, and uploads a file in either format, which replaces the saved mapping and is stored organised by team.

Nothing is saved until **Save team mapping**. With unsaved changes a bar stays at the bottom of the screen with their number, how many findings change owner, the errors blocking the save, **Review changes** (the changes per team and their effect), **Discard** (after a confirmation) and **Save team mapping**. Leaving the tab, the page or the browser tab with unsaved changes asks first. A file still in the older format shows a note and the bar, since saving writes it organised by team.

### Settings Access Tokens

![Settings access tokens](screenshots/settings-access-tokens.png)

The tab shows the MCP endpoint URL, the form for a new token, the user's tokens with their access level and last use, and recent changes made with tokens.

### Settings Behaviour

System administrators choose [which decisions require tickets](configuration.md#assessment-tickets).

### Settings System

System administrators see the **System** tab: the process, every background timer with its last run and an editable interval within fixed bounds, the local databases with their size, free pages and rows, the scheduled rebuild policy with **Rebuild now** per database, and the SQLite files no store uses. See [System statistics](configuration.md#system-statistics-and-maintenance).

### Settings Archives

![Settings archives](screenshots/settings-archives.png)

The archive tab exports, imports, previews, applies, and downloads project archive snapshots.
