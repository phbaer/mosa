---
type: Reference
title: Workflow diagrams
description: A flowchart of the core mosa review workflow.
---

# mosa Workflow Flowcharts

This document summarizes the overall mosa workflow.

## 1. Core mosa Workflow

```mermaid
flowchart TD
    User[Reviewer or Analyst] --> UI[Vue Frontend]

    subgraph Frontend["mosa Frontend"]
        Dashboard[Dashboard]
        ProjectView[Project View]
        Statistics[Statistics View]
        Settings[Settings]
        RescoreDialog[Assessment and Rescoring Dialog]
    end

    UI --> Dashboard
    Dashboard --> ProjectView
    ProjectView --> Statistics
    ProjectView --> RescoreDialog
    UI --> Settings

    subgraph Backend["mosa Backend"]
        API[FastAPI API]
        Grouping[Grouping and Aggregation Logic]
        Rules[Team Mapping, Roles, Rescore Rules]
    end

    subgraph DT["Dependency-Track"]
        Projects[Projects and Versions]
        Findings[Vulnerability Findings]
        FullVulns[Project Vulnerability Details]
        BOM[Project BOM]
        Updates[Assessment Updates]
    end

    Dashboard --> API
    ProjectView --> API
    Statistics --> API
    Settings --> API
    RescoreDialog --> API

    API --> Projects
    API --> Findings
    API --> FullVulns
    API --> BOM
    API --> Updates

    API --> Grouping
    API --> Rules
    Grouping --> UI
    Rules --> UI

    RescoreDialog -->|Apply assessment| API
    API -->|Write lifecycle state, details, suppression, justification| Updates
    Updates --> API
    API --> ProjectView
```
