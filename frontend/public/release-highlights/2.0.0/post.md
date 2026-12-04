# 🌊 Meet mosa: a brighter way to review vulnerabilities

Since **v1.0.26**, DTVP has grown into **mosa**—a fresh identity and a more complete home for vulnerability review. Explore a redesigned workspace, bring your team into the loop, and let AI agents help with the groundwork while people stay in charge of decisions.

## ✨ See the whole story as you review

The refreshed project view brings your backlog, finding context, team decisions, and live project statistics together. Open the assessment workspace to compare evidence and affected components beside the decision form—then keep moving through the review without losing your place.

![mosa's redesigned project review with the finding backlog, assessment context, and project statistics](project-view.png)

![The assessment workspace keeps finding context and evidence beside the decision form](assessment-workspace.png)

## 🤝 Let agents help. Keep people in control.

mosa now speaks MCP, so AI agents and scripts can work with vulnerability information through personal access tokens. They can prepare team-assessment drafts and add code evidence for reviewers to inspect. Every draft waits for a person’s review; agents cannot approve decisions or apply code evidence on their own.

![Access-token settings show the MCP endpoint and controls for agent access](settings-access-tokens.png)

## 🧭 Keep your decisions, history, and recovery together

mosa keeps the assessment record and history together, then exports decisions back to Dependency-Track. It helps you understand findings that disappear or change, repair inconsistent assessments, and create verified backups you can restore. CycloneDX exports can carry assessment context in standard fields, too.

> ⚠️ **Before upgrading:** This is a breaking rename. DTVP installations, stored records, tokens, clients, and archives are not directly compatible with mosa; plan how to recreate or separately convert them before switching. Set a strong `MOSA_SESSION_SECRET_KEY` (at least 32 bytes). Everyone will sign in again under the new session policy.
