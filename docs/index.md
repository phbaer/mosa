---
okf_version: "0.3"
title: mosa documentation
description: Guides, reference material, and decisions for reviewing dependency vulnerabilities with mosa.
---

# Assessment and review

- [Assessment model](assessment-model.md) - Assessment lifecycle, team ownership, severity, and evidence rules.
- [Review workflows](review-workflows.md) - Review, filter, and update findings or manage project archives.
- [Screen guide](screens.md) - Walkthroughs of the mosa screens, from project navigation to assessment and administration.
- [Workflow diagrams](workflow-flowcharts.md) - A flowchart of the core mosa review workflow.
- [Vulnerability card layout](vulnerability-card-layout.md) - Finding card layouts, field rules, responsive behavior, and acceptance criteria.
- [Device cybersecurity review assurance](validation.md) - Proposed site assurance protocol, engineering checks, and evidence for device cybersecurity reviews.

# Installation and operations

- [Deployment](deployment.md) - Container deployment, networking, OIDC setup, and runtime image options.
- [Upload SBOMs from CI](ci-upload.md) - `mosa-upload` and the workflow action for GitHub, GitLab, Gitea, Forgejo, Jenkins and other CI systems, on Linux and Windows.
- [Configuration](configuration.md) - Settings, environment variables, and defaults for mosa installations.
- [Migration guide](migration.md) - Upgrade a packaged installation and migrate archive publishing.
- [Backup and restore](backup-and-restore.md) - Create, validate, and restore instance dumps and verify recovery.
- [Runtime and capacity](runtime.md) - Background work, caching, diagnostics, request limits, and performance measurements.

# Integrations and data exchange

- [AI and API access](ai-access.md) - Configure personal access tokens and use mosa's MCP tools and API.
- [Code evidence](analysis-integrations.md) - Submit, review, and manage supporting code evidence in mosa.
- [External integration API](integration-api-surface.md) - HTTP API contracts mosa expects from external integrations.
- [Import, local state, and export](import-export.md) - Local assessment storage and how mosa imports from and exports to Dependency-Track.
- [CycloneDX inventory and VDR](cyclonedx-export.md) - Exported CycloneDX documents, their assessment fields, and remediation recommendations.

# Development, architecture, and security

- [Development and testing](development.md) - Local development, test commands, CI, and release workflow.
- [Version overrides design](version-overrides-design.md) - Implementation design for a base assessment with version-specific exceptions.
- [Native vulnerability matcher investigation](vulnerability-matcher-investigation.md) - Assessment of advisory sources, matching gaps, and options for a native matcher.
- [mosa threat model](threat-model/README.md) - Production assumptions, trust boundaries, verified controls, and remaining exposure.
- [Historical mosa and Agentyzer threat analysis](archive/threat-model-results/report.md) - Archived OWASP pytm analysis of the former Agentyzer and vscorer integrations.

# Product identity

- [mosa guide](mosa-guide.md) - Product name, voice, ecosystem, visual identity, and colours.
- [mosa concept](mosa-concept.md) - The pond ecosystem behind mosa's product identity.

# Architecture decision records

- [Architecture decision index](adr/index.md) - Individual decisions and the implementation status reference.
