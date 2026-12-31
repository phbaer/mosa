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

The dashboard keeps project search and the optional CVE field together above the results. Projects are grouped by classifier. Open a project by its name, or enter a CVE first to open that finding in the project you select. Each card shows its versions. Reviewers also have the archive export on the card of a project that supports it.

A card shows the project's name and, in front of it, an icon for its type: **managed** for a project another system holds (Dependency-Track), **direct** for a project whose SBOMs are uploaded to mosa. The two icons differ in shape and tint, and each has a text for screen readers. A Dependency-Track project and a direct project with the same name are two cards next to each other, told apart by the icon. mosa identifies a project by an internal ID, which appears in the address of its page and never as its name ([ADR 0027](adr/0027-project-id-label-type.md)). The header, the SBOM page, the statistics page and the lists in Settings show the name and the type the same way. Checked against the component tests on 2026-12-15; not looked at in a browser by a person. The card of a direct project also has **Manage SBOMs**, and for system administrators **Delete project**. A direct project without an uploaded SBOM has a card without versions.

A direct project is reviewed like any other project: its findings are assessed in the project view, and reviewers have the **Sources** menu and the archive export for it. In that menu **Check all versions for vulnerabilities again**, or **Check again** beside one version, matches the uploaded SBOMs against the vulnerability feeds again, as does **Check for vulnerabilities again** in the [vulnerability check notice](#vulnerability-check-notice); a system administrator starts the same check for every direct project under [Settings → Vulnerability feeds](#settings-vulnerability-feeds). These controls follow what the server says the project supports. This was checked against the component tests on 2026-12-15, with the server's answers simulated; it was not checked against a running server. The server offers the archive export for a direct project since 2026-12-14; that control was not looked at in a browser.

The texts of the project view name the system that holds the project. For a Dependency-Track project that is Dependency-Track. A direct project is held by mosa, so its texts name no other system: a saved assessment that waits for a retry reads **Saved — export pending**, clearing an assessment says that it is cleared in mosa, and the **Sources** menu offers a new read but no request for a new analysis, because every read matches the version again. The list of all projects names the system only when every project has the same one, and says **the source** otherwise. The server sends the name with each project (`mosaExternalSystem`). This was checked against the component tests on 2026-12-14, not in a browser.

A card carries an **Ambiguous project** note in one rare case: Dependency-Track has a project whose name is exactly the internal ID of a direct project, for example a Dependency-Track project literally named `direct:Shop API`. Links can then mean either project. The project toolbar shows the same note.

### Direct Project SBOMs

No screenshot yet. This description was checked against the component tests and a simulated browser run (Chromium, server answers simulated) on 2026-12-14; it was not checked against a running server.

The page that manages the uploaded SBOMs of a direct project is opened with **Manage SBOMs**, on the dashboard card or in the project toolbar. Its address and heading use the project's name. The page has no tabs. It has two sections, and a version selector in its header:

- **Uploaded SBOMs** shows the uploads of the selected version, with the root mosa created for an upload that has none (**Edit root** for reviewers and system administrators), the conflicts between uploads and the skipped entries. Reviewers and system administrators upload a further SBOM and remove an upload here.
- **Versions** lists the versions with their number of uploads and their latest upload. A version is selected by its name; reviewers and system administrators can remove it.

Everything else of a direct project is on the pages every project has. The header links to them for the selected version:

- **Open findings** leads to the [project view](#project-review) of the project.
- **Open SBOM tree** leads to the [SBOM hierarchy](#sbom-hierarchy) of the selected version (`/project/direct:<name>/sbom?version=<version>`).
- **Download inventory** downloads the selected version's SBOM through the [CycloneDX export](cyclonedx-export.md) every project uses.

What the vulnerability check of a version covered is said in the project view, see [Vulnerability check notice](#vulnerability-check-notice).

### Project Review

![Project review](screenshots/project-view.png)

Select a vulnerability to read its saved assessments, review supporting evidence, or update its decision. On desktop the filtered backlog stays on the left. Selecting a team also scopes the finding’s evidence and assessment editor.

Filters can be changed during the initial load. The list refreshes with the latest selection once that load finishes.

### Vulnerability Check Notice

No screenshot yet. This description was checked against the component tests and a simulated browser run (Chromium, server answers simulated) on 2026-12-15; it was not checked against a running server.

Where mosa matches the components of a version against the advisory data itself, the check can leave something open. The project toolbar then shows a **Vulnerability check** note that names the versions concerned, so that "no findings" is not read as "clean". The note opens in place and shows for each of these versions:

- **Checked** and **Not checked** name the ecosystems that were, or were not, compared with the advisory data.
- **Components that could not be compared** gives their number, split by reason: no package URL, an ecosystem the matcher does not support, or no version.
- **Undecided** gives the number of components for which an advisory exists and mosa could not decide whether the version is affected. They are not findings and they are not clean. **Show the undecided components** opens a table with the component, its version, the advisory and the reason.

Where another system gives the findings of a version (a Dependency-Track project), mosa matches the version against the vulnerability feeds as well and compares the two. The note then has a **Vulnerability feeds** line, which is information and not a warning: it names the versions and the other system, says how many findings only the feeds and only the other system give, and explains that the comparison uses the original source findings. Opened, it shows for each version:

- how many of the other system's findings the feeds give as well;
- **Found by the vulnerability feeds only** and **Found by** the other system **only**: tables with the component, its version, the vulnerability, the severity, the reason, and for a feed finding the fixed version and the feeds. A table names at most 200 findings and says when it is cut;
- **What the check against the feeds covered**: the same coverage as above. A gap there is no gap of the other system's findings, so it is not shown as a warning.

The reasons are explained in [Vulnerability matching](vulnerability-matching.md#7-comparison-with-the-findings-of-another-system). When [managed feed findings](configuration.md) are enabled, reviewers can assess feed-only findings locally.

A reviewer sees **Check for vulnerabilities again** in the note. It asks for a new read of every version of the project: a direct version is matched again, and a Dependency-Track version is read from Dependency-Track again and compared again. The note tracks which versions are waiting, succeeded, failed, or could have stale results after an interrupted check. A failed check can leave the prior result visible. Direct project reports flag conflicts, skipped entries, and unresolved references from assembly. The same request is in the **Sources** menu.

The recheck action remains visible to reviewers even when there are no gaps or differences. If a report cannot be loaded, the note says for which versions and offers **Try again**. The project view asks for a report only for a version whose project list entry has the `checkReport` capability, and reads it from `GET /api/project/{project_uuid}/vulnerability-check`. Direct projects have this capability, and Dependency-Track projects have it unless `MOSA_FEED_COMPARISON` turns the comparison off. A root that an upload gives without a package URL, or that mosa created, counts as a component without package URL, so most direct projects show the note. The comparison is read when the page is opened, when a version was read again and after **Check for vulnerabilities again**; a feed sync alone does not refresh an open page.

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

**More filters** includes **Reopened after approval**, **Reopening reason**, conflict reasons, **Found by** (Dependency-Track, the vulnerability feeds, or both: a group with a finding from that source; it appears only when the administrator turns on the feed findings of managed projects, [ADR 0038](adr/0038-project-sbom-modes.md), decision 15), new findings, the CVSS toggles (not rescored, version mismatch), original severity, SSVC priority, KEV/CISA evidence and dependency; its summary says how many of them are set.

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
of the project. A link can name the version to open with `?version=`, by its
UUID or by its name. The page is the same for every project, so the tree of a
direct project is here too. Each component sits under the parent that reached it first, at
its shortest distance from the project root.

The tree sits in a frosted box. It opens with the first two levels shown; **Show**
sets how many levels are visible, or all of them. A branch can still be folded or
unfolded on its own. A component with more than one parent shows how many others
depend on it.

The search field filters the tree by name, version, package URL or ref. The filter
applies after a short pause in typing, and a spinner shows while it is pending. The result
keeps each match and the components above it, so the path to every match stays
visible. While a search is active, folding does not apply.

On a finding card, **hierarchy** next to a component's **chains** shows the same
tree in a dropdown, for that finding's version and with the component name in the
search; see [Vulnerability Card Context](#vulnerability-card-context). The SBOM
page has a **Back to <project>** link at the top.

Components the root cannot reach are listed below the tree and are filtered by the
same search. A BOM without a root component shows no tree. The page lists every
component; nothing is cut off. The tree comes from
`GET /api/project/{project_uuid}/sbom-hierarchy`.

## Vulnerability Review Details

The **Changes requested** quick view and status toggle isolate open reviewer
requests. **History** in the project toolbar reopens recently viewed or
changed vulnerabilities without changing the list filters; **Changes only**
helps locate saved assessments that need correction.

### Advisory Tab

The **Advisory** tab opens first when a vulnerability is opened. It shows what the vulnerability's advisories say, from each source that states it. Nothing in it is an assessment: assessments are on the Assessment tab.

- **Summary:** the attack conditions from the CVSS vector (for example "network, low complexity, no privileges"), the weakness (CWE) identifiers, and the remediation advice when a source gives one.
- **Descriptions:** one tab per source, labelled with the source's badge, so descriptions that differ stay separate. A description that no feed names is listed under a **Dependency-Track** tab. Long descriptions scroll inside their panel.
- **Severity by source:** one row per rating, with the badge of every source that states it, the CVSS version, the rating and score, and the vector. A rating marked **primary** is the one mosa uses for the vulnerability's headline severity. Sources that agree on a rating share a row. A rating marked **shared record** comes from an advisory record that covers several CVEs, so it may belong to another one of them.
- **Affected CPEs:** a tab beside the severity list, showing the first 20 criteria and the number left out.
- **References:** the advisory pages (NVD, MITRE, GitHub Advisory) appear as buttons. Other links appear once, with the badges of every source that cites them.
- **Mitigations:** each mitigation appears once, with the badges of every source that states it.
- **SSVC exploitation:** the CISA Vulnrichment and CISA KEV values that mosa has cached for the vulnerability, with the date each was assessed. These are CISA's values, not the team's SSVC decision.
- **Products:** the products the advisories name.
- **Sources:** the feeds that report the vulnerability.
- **May be the same issue:** the other CVEs that one advisory record names together with this one, to review together.

In the expanded vulnerability window, the description tabs and the right-hand sidebar scroll on their own; the severity list stays at the bottom of the pane.

### Vulnerability Card Context

![Vulnerability card overview](screenshots/vuln-card-overview.png)

Opening a finding shows its card beside the filtered backlog on desktop, on the [Advisory tab](#advisory-tab). The **Context** tab holds what mosa knows about the finding in this project. **Decision and rationale** lists saved Global and team assessments with their full text. Distinct saved rationales across findings carry location labels. **Affected scope** shows components, project versions and team coverage. **Approval record** names recorded approvers. These sections stack on a phone.

The expanded card shows the advisory title beneath the finding ID. The source appears beside the finding counts. The compact card uses a marker when mosa knows where the finding came from: **Dependency-Track**, **Feeds** (found only by the vulnerability feeds) or **Both**. Hovering the marker names the source in words. Cards without a mark show no marker. The same source is the **Found by** filter in **More filters**; see [ADR 0038](adr/0038-project-sbom-modes.md).

**Needs attention** lists each issue on its own unnumbered row. Change requests and blockers appear first, followed by review items and draft changes. A reopened assessment shows its cause, who made the change and when, where recorded. **Review Global decision** opens the editor.

**Where it was found** lists every reported component once, with its teams (catch-all teams marked). Under each component, one line per product version shows the assessment state of the finding there, or **not reported**. When the SBOM writes the component version differently from its package URL, the line adds **compared as** with the version the matcher compared. The first eight versions are shown; **Show all N versions** lists the rest. A line with a finding has two buttons:

- **chains** opens a dropdown with the dependency chains by which the component enters that version. When the server stopped following the dependencies at its limit, the dropdown says that the paths are incomplete.
- **hierarchy** opens a dropdown with the [SBOM hierarchy](#sbom-hierarchy) of that version, searched for the component. If it cannot be loaded, the dropdown says so and offers **Try again**.

When findings carry different assessments, **differences** above the list opens the comparison in a dropdown; see [Differences Between Findings](#differences-between-findings). Only one dropdown is open at a time. It closes with Esc, a click outside it, or when the page behind it scrolls; scrolling inside the dropdown keeps it open. Esc closes the dropdown only, not the card. The stored assessment evidence is not repeated here: it is on the Assessment tab.

Dependency graphs keep components at a fixed readable size inside a scrollable
viewport capped at 320 px high and the available width. Long component names wrap
to two lines and shorten with an ellipsis; hovering a node reveals its full name
and teams. Component boxes share dimensions, and merged branches keep their nodes
apart. Horizontal and vertical scrolling preserve readability on narrow screens.

The assessment tables comma-group product versions for the same component
version and decision; component versions share a row only when their complete
release coverage and assessment agree. Different coverage and decisions remain
separate.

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

The Global editor shows team decisions with their rationale, author and approval status. Teams without a separate decision share a coverage line. The overview identifies unsaved team edits. **Open** selects the team and preserves the Global draft. **Copy to Global draft** copies the team state and justification. The reviewer can edit the Global rationale before saving or approving. When former teams have left assessments, the overview counts them; the count leads to **Stored assessments** below the form, on the same tab.

### Assessment Workspace

![Assessment workspace](screenshots/assessment-workspace.png)

| Available width | Review layout |
| --- | --- |
| Below 1200px | The finding fills the review area. **Back to findings** restores the filtered list and its scroll position. |
| From 1200px | The filtered backlog remains visible on the left. Each selectable row shows vulnerability ID, component, status and severity. |
| From 1440px | Filtered statistics appear on the right of the findings list and stay visible alongside the backlog and selected finding during review. |

**Previous** and **Next** follow the current filtered order. A finding opens on
the **Advisory** tab. With the side-by-side workspace on, the assessment form
stays on the right and the left pane opens on **Context**. The tabs above the
left pane (**Advisory**, **Context**, **Code Evidence**, **History**) replace
what it shows; the form stays where it is.
Switching among **Assessment**, **Code Evidence**, and **History** keeps the draft. Reloading the vulnerability or loading the project again keeps it too, and the browser asks before a page with a draft is closed.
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

When findings carry different assessments, each one has a letter in the matrix and "Show differences" compares them field by field. The card shows a warning ("Why this is inconsistent") only when the differences make the vulnerability inconsistent; differences that are expected, such as version-specific parts, get a neutral note ("Assessments differ between findings"). A version with a [dedicated assessment](assessment-model.md#dedicated-assessments) is marked "dedicated" under its column header. Only reviewers have the Global tab; everyone else starts on the team of the team filter, else on the first team tab. On a team's tab, a row above the form selects what it edits: **All versions**, one of the team's dedicated records (named by its versions), or **+ Dedicated assessment** for a new one.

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

The conflict dialog appears when Dependency-Track changed the underlying analysis while a reviewer was editing; it compares the current server state with the pending change. **Discard My Changes** loads the server state and drops the draft; if the state cannot be loaded, the draft stays.

A draft is always compared with the assessment it was started from. When **Reload** finds a newer one, mosa asks whether to keep the draft on top of it or to discard the draft. Until that is decided, saving reports the conflict.

## Statistics

### Statistics Page

![Statistics page](screenshots/statistics.png)

The statistics page summarizes severity and state trends across project versions. Its exploitation section counts the groups CISA KEV lists (with their findings and those that also have an EPSS score of 0.1 or more), shows the EPSS distribution, an exploit prediction grid that crosses each group's CVSS base score (rows, in whole-point bands) with its EPSS probability (columns: below 1%, 1–10%, 10–50%, 50% and above, unscored), counts the groups in each cell, and marks the KEV-listed ones; the top-right corner holds the groups that are both severe and likely to be exploited, and reports whether each source is current, stale, not loaded or unavailable.

### Statistics Sidebar

![Statistics sidebar](screenshots/statistics-sidebar.png)

The **Filtered statistics** heading sits above the summary cards. The cards follow the current filters and show dependency counts, severity and analysis distributions, and open and assessed counts by team or group. Below 1440px, open **Statistics** in the review toolbar or **Filters → Results** from the findings list.

## Configuration And Archives

### Settings

![Settings](screenshots/settings.png)

Settings opens on **Team Mapping** for system administrators; see [Settings Team Mapping](#settings-team-mapping).

Every user can open Settings for the **Access Tokens** tab, which creates and revokes personal tokens for AI agents and scripts and lists the changes made with them; see [AI and API access](ai-access.md). System administrators also manage the upload tokens of automation users on that tab. System administrators manage user assignments and workspace configuration. Reviewers have access to Archives, Runtime and **Export**, which lists the assessments that have not reached Dependency-Track, shows why an export is failing, and exports or discards entries on request; see [Import and export](import-export.md).

In **Team Groups**, search by group name, direct team, or nested group. Each dropdown summarizes the selected members. Open the direct-team or nested-group dropdown and check the members to include. It stays open for multiple selections and offers search for six or more choices. **User Roles** lists people who have signed in through SSO and lets administrators find them by email or subject. The visible directory checks for new SSO sign-ins every 15 seconds and when you return to the tab, preserving unsaved edits. Combine role, team and sign-in status filters to narrow the directory. Users appear under **OIDC-managed users** after their first SSO sign-in. Manually entered users awaiting that sign-in appear under **Preconfigured users**. Each heading counts the matching users. Wider screens show multiple users per row. Each card leads with the user ID. An SSO email, when available, appears on its own line above teams and last sign-in. A lock beside **SSO** marks an identity managed by the sign-in provider. Use the pencil to edit a user ID before its first sign-in. Blue search icons identify analysts, green check badges identify reviewers, and a purple shield marks administrator access. It uses the same picker for team assignments and vertical role buttons. Click the reviewer badge to grant or remove review rights and the shield to toggle administrator access independently. The operator-granted shield is locked. Use **Save Changes** to apply edits.

Signing in does not grant access ([ADR 0042](adr/0042-access-for-assigned-users-only.md)). **Waiting for access**, above the directory, lists people who signed in without a grant, newest sign-in first, with their email. **Grant analyst** and **Grant reviewer** add them to the directory at once; **Dismiss** hides them until they sign in again. The foot of each card shows **Has access**, **No access** or **Blocked**. **Grant access** and **Remove access** change the card, and **Save Changes** applies them; removing access ends the user's sessions. **Block** asks for a reason and takes effect at once; hover the badge for who blocked the user, when and why. Neither button is offered for your own account or the operator's. **Access record**, below the form, lists every access change with who made it. When `MOSA_ACCESS_MODE=open`, a warning above the directory says that anyone the identity provider admits can read all data.

**Groups from the identity provider**, below the waiting list, grants a group the analyst or reviewer role ([groups](configuration.md#groups-from-the-identity-provider)). Each granted group shows its role as a dropdown that changes it at once, how many signed-in users have it (open to list them), and who granted it when. **Remove** asks before it takes the group's access away and ends the sessions of members nothing else admits. To grant a group, type its name, or pick one of the groups seen at sign-in, choose the role and press **Grant group** or Enter. Waiting users list their groups. A card of a user admitted only by groups says **Access through**, the groups and the role they give; the card's role badges show the directory entry only. Without `MOSA_OIDC_GROUPS_CLAIM` the section says that groups grant nothing and names the setting. The section is hidden in `open` mode.

A signed-in user without access sees only *Your access is pending*, with the account they are signed in as and **Sign out**; a blocked user sees *Your access is blocked*. Nothing else of mosa loads for them, and a page that loses its access while open moves there.

The robot button marks a user as an **automation user** ([ADR 0025](adr/0025-automation-users.md)): an account for a machine such as a CI pipeline. It cannot sign in and holds SBOM upload tokens. Switching it on clears the reviewer role, administrator access and teams of that user and locks those controls; the card then says what the account is instead of offering teams. The button is locked for the operator-granted administrator and for your own account. To add an automation user, use **Add user**, enter its name and switch the robot button on. The role filter has an **Automation user** entry; automation users are not listed as analysts. Saving the directory keeps the mark of every automation user. See [Automation users and SBOM upload tokens](configuration.md#automation-users-and-sbom-upload-tokens).

In **Rescore Rules**, choose an assessment state and CVSS version. Each row sets one metric when that state triggers rescoring. Choose a value by name, remove an override with ×, or use **Add metric** to define another. Other states and versions keep their settings. **Raw JSON editor** exposes the complete document, including custom metric definitions and relationships. Administrators can also upload a rules file.

### Settings Team Mapping

![Settings team mapping](screenshots/settings.png)

Saving the team mapping, team groups, rescore rules or user roles is refused when somebody else saved the same settings after they were loaded. Reload, then make the change again. API clients get this check with the `ETag` of the read as `If-Match`; without the header, a save replaces what is stored.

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

<a id="settings-upload-tokens"></a>

#### Upload tokens

No screenshot yet. This description was checked against the component tests on 2026-12-15.

For system administrators the **Access Tokens** tab has a second section below the personal tokens, **Upload tokens**. It lists the SBOM upload tokens of the automation users and creates and revokes them ([ADR 0025](adr/0025-automation-users.md)). Other users do not see it.

- **New upload token:** choose the automation user, name the token, choose one or more direct projects, enter the SBOM root without its version, and set the expiry in days, up to the limit of the server. The token uploads only SBOMs with that root, at any version of it, and only to the chosen projects. The list shows the root; a token bound to one version shows it as `root@version`.
- **After creation** the token is shown once, with **Copy**. It cannot be shown again; store it as a secret of the pipeline.
- **Tokens of <user>:** one table per automation user, also for a user without tokens, with the name, the projects, the status (active, revoked or expired), and when the token was created, expires and was last used. **Revoke** asks for confirmation and is offered for active tokens only.
- **Other states:** while access tokens are turned off, the section names the setting that enables them (`MOSA_ACCESS_TOKENS_ENABLED=true`). Without an automation user it says so and links to **User Roles**. Without a direct project the form says that one is needed first. A failed request shows the reason the server gave.

### Settings Vulnerability Feeds

No screenshot yet. This description was checked against the component tests on 2026-12-15.

System administrators have a **Vulnerability feeds** tab for the local mirror of the public advisory feeds ([ADR 0009](adr/0009-native-vulnerability-matcher.md)).

- **The table** lists each feed with its status (never synced, up to date, failed), whether the last sync read only the changes or the whole feed, the last success, the number of records, and the licence and attribution. A failed sync shows its error; for a certificate failure the error starts with the certificate authorities mosa trusted ([configuration](configuration.md#certificate-authorities-for-outbound-https)).
- **Sync all** and **Sync now** start a sync in the background. The tab follows it until it has finished. Only one sync runs at a time.
- **Check all projects again** asks mosa to match every version of every direct project against the mirror again, now. It reads no feed and can be used while a sync runs. The tab says how many versions are checked, that the check was already waiting, or that there is no direct project. mosa starts the same check on its own after every feed sync, upload and upgrade ([runtime](runtime.md)).

### Settings Behaviour

No screenshot yet. This description was checked against the component tests on 2026-12-15.

System administrators have a **Behaviour** tab for settings that change how the application behaves for everyone. It holds:

- **Assessment tickets**: [which decisions require tickets](configuration.md#assessment-tickets).
- **Assessment emails**: the email and agent-label defaults for assessments ([configuration](configuration.md)).
- **Vulnerability feeds for managed projects**: a switch that adds the findings of the vulnerability feeds to Dependency-Track projects, marked by source, for assessment in mosa only. Off by default; such findings are never exported.

### Settings System

System administrators see the **System** tab: the process, every background timer with its last run and an editable interval within fixed bounds, the local databases with their size, free pages and rows, the scheduled rebuild policy with **Rebuild now** per database, and the SQLite files no store uses. See [System statistics](configuration.md#system-statistics-and-maintenance). When `MOSA_ACCESS_MODE=open`, the tab starts with a warning that anyone the identity provider admits can read all data ([ADR 0042](adr/0042-access-for-assigned-users-only.md)).

### Settings Archives

![Settings archives](screenshots/settings-archives.png)

The archive tab exports, imports, previews, applies, and downloads project archive snapshots. The project to export is picked from a list that shows each project's name, with "(direct)" after a direct project; when the list cannot be read, type the project's ID (`direct:<name>` for a direct project). While [export is disabled](import-export.md#export), the two apply buttons are off for the archive of a Dependency-Track project and stay on for the archive of a direct project, which is written inside mosa. Applying an archive that would create a direct project shows the server's refusal unless you are a system administrator; see [Project Archives](review-workflows.md#project-archives). The buttons were checked in the component test `Settings.spec.ts` on 2026-12-14 with simulated previews, not in a browser.
