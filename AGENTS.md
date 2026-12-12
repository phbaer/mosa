# Agent Onboarding

This repository uses a generic AI agent entry framework:

- Read `README.md` first. It is the canonical project overview for architecture, structure, commands, workflows, and update policy.
- Use the README as the first source of context, then inspect only the code and configuration needed for the current task.
- If the README conflicts with source code, configuration, tests, package metadata, or lockfiles, trust the source and update the README.
- After implementing meaningful behavior, architecture, API, integration, configuration, workflow, command, or repository-structure changes, update `README.md` in the same change.
- Keep the [threat model](docs/threat-model/README.md) current. Model production as publicly reachable with the worst plausible configuration. Review every change for security impact. When trust boundaries, data flows, privileges, storage, integrations, deployment or controls change, update the model, rerun its analysis and refresh the findings in the same change.
- Do not maintain a second architecture overview in agent-specific files. `AGENTS.md` and `skills/*/SKILL.md` are routing hints that point agents back to the README.
- The generic project skill entry point is `skills/project-entrypoint/SKILL.md`; `skills/mosa-project-memory/SKILL.md` is the mosa project-memory entry point.
- Use `uv` for Python/backend work from the repository root. Use `npm` for the Node/frontend part from `frontend/`.
- Do not add `Co-Authored-By` trailers to commit messages, and do not add
  "Generated with Claude Code" or any other AI-tool attribution to commits,
  pull requests, or comments.
- Plan versions in Forgejo milestones and tracking issues, not in repository
  files; see [Release planning](docs/development.md#release-planning).

The `.codex` and `.agents` directories in this checkout are mounted read-only, so the skillset lives in the normal repository tree.
