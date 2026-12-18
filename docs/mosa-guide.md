---
type: Reference
title: mosa guide
description: Product name, voice, ecosystem, visual identity, and colours.
---

# mosa guide: name, language, ecosystem and colours

[Project overview](../README.md) · [ADR index](adr/README.md) · [Concept brief](mosa-concept.md)

| | |
| :--- | :--- |
| Identity status | Implemented in this branch; see [ADR 0017](adr/0017-mosa-identity-and-identifier-rename.md). |
| Verification | Frontend production build passed with Node 26.10.0; visual review of both app themes remains outstanding. |
| Owner | Product owner / repository maintainers |

## Name

**mosa** is the product name. Always spell the brand in lowercase, including in prose, headings, interface copy and the logo. The wordmark may be followed by the tagline “Make sense of the stream.”

**Recursive acronym (accepted brand wordplay, 2026-12-01):** **MOSA** means “mosa organises security assessments.” The initial **M** expands back to the product name, making the acronym recursive. Write the product name as lowercase **mosa** everywhere; uppercase **MOSA** is only for explicitly naming the acronym. This is a mnemonic for the workspace, not a claim that mosa makes assessment decisions.

mosa is also a short form evoking *Mosasaurus*. The genus name refers to the Meuse, Latin *Mosa*, near Maastricht; see the Natural History Museum account and the [name research in the concept brief](mosa-concept.md#references). This association is a naming story, not a claim about product capabilities.

The former product name DTVP first expanded to “Dependency Track Vulnerability Processor” and was later reinterpreted as “Does This Violate Policy?” This history is supplied by the product owner. mosa supersedes the River identity on this branch. Old names remain in historical records; active product-owned identifiers have been renamed without compatibility aliases.

## Promise and voice

**Tagline:** “Make sense of the stream.”

Use British English in documentation and interface copy. Preserve spelling in code identifiers, API fields, file paths, official titles and quoted source text.

mosa helps software teams turn Dependency-Track findings into clear, consistent review decisions. People can compare findings across project versions, bring evidence into the discussion, and keep assessment context and history close at hand. The interface should make it easy to see what needs review and decide what to do next.

mosa is open source under the MIT licence and welcomes everyone who wants to use, understand, adapt, or contribute to the project. Present the work with a polished, dependable tone and an approachable personality; let Melo and the illustrations carry most of the playfulness. Keep claims tied to shipped behaviour. Existing UI labels such as **Projects**, **Findings**, **Assessments**, **Integrations**, **Sources**, **Teams**, and **Review** remain the primary navigation and action vocabulary. Use a waves icon to connect Findings to the river, a branching icon for Sources/tributaries, and waves beside recent updates as a quiet Ripples cue. Use “downstream” only as supporting language when the next action is explicit. Water language and icons support familiar controls; they do not replace them.

Never imply that an assessment, accepted risk, suppression, or recorded decision means a vulnerability has been fixed. Say “remediated” only when the relevant source confirms remediation. Do not imply every finding or source is covered, or that changes propagate instantly.

## Ecosystem schema

The pond is the conceptual centre: a focused shared workspace where people consider evidence and make assessments. The river is the stream of incoming and changing findings that reaches that workspace. Tributaries are independent data sources and integrations. Ripples are changes that may prompt renewed review or notify affected people. Downstream means the next action selected by a person or workflow. Melo is a friendly companion, not an assessment authority.

```mermaid
flowchart LR
  T[Tributaries<br/>Sources and integrations] --> R[River<br/>Incoming and changing findings]
  R --> P((Pond<br/>Shared assessment workspace))
  P -->|New evidence or changed context| W[ Ripples<br/>Reassessment and notifications ]
  W --> P
  P --> D[Downstream<br/>Fix · accept · monitor · investigate]
  M[Melo<br/>Companion mascot] -. helps people navigate .-> P
```

| Term | Meaning in the mosa story | Product wording and guardrail |
| --- | --- | --- |
| **mosa** | The product and the organising ecosystem | “Make sense of the stream.” Do not imply full coverage or automatic remediation. |
| **Pond** | Shared place for team review, assessment and collaboration | Keep **Projects**, **Findings**, and **Assessments** in the UI; Pond is a narrative concept unless a product feature explicitly adopts it. |
| **River** | Continuing flow of findings and changing security information | Use to explain the journey, not to claim that all sources are connected. |
| **Tributaries** | Inputs from scanners, Dependency-Track and other sources | UI labels remain **Integrations**, **Sources**, or **Data sources**. Dependency-Track remains optional where the deployment supports alternatives. |
| **Ripples** | The potential effects of new evidence or changed context | Name the actual changed finding, assessment, notification or affected release. Avoid promises of instant propagation. |
| **Downstream** | The next action or disposition | Be precise: fix, accept with rationale, monitor, investigate, or defer. A decision is not proof of remediation. |
| **Melo** | Friendly mosasaur companion | Use for onboarding, empty states and optional help. Never make the mascot the only source of status, instruction or accessible text. |

The illustration below is conceptual artwork, not a verified architecture diagram. Its source integrations and outcomes are examples, not claims about installed or remediated findings. The SVG is the canonical vector artwork and can be imported into diagrams.net for later rendering. Sidebar item **02 · Mosa** names the river and uses a Latin name for the Meuse/Maas ([Getty Thesaurus of Geographic Names](https://www.getty.edu/vow/TGNFullDisplay?find=&nation=&place=&subjectid=7006865)); the product name remains lowercase **mosa**.

![Conceptual mosa ecosystem drawing with source tributaries, a river of findings, the shared pond, Melo, ripples and downstream actions.](images/mosa-ecosystem.svg)

## Visual identity and assets

The wordmark combines the existing Lucide **Radar** icon with the lowercase name **mosa**, set in the self-hosted Manrope family. Size the icon to the height of an uppercase M and align it to the text baseline. Leave a small gap equal to the spacing between letters. Use the same wordmark in the ecosystem illustration. Keep the icon and wordmark together as the complete logo. Keep the tagline separate from the logo; do not attach the mascot to it. Melo remains a separate supporting character. The generated ecosystem scene is a conceptual explainer, not a literal UI screenshot or deployed-system diagram.

| Use | Asset |
| --- | --- |
| Product logo | Existing Lucide Radar icon with lower-case **mosa** in the app header and sign-in screen; [`data/mosa-wordmark.svg`](../data/mosa-wordmark.svg). |
| Browser favicon | Standalone Lucide Radar icon in [`data/mosa-favicon.svg`](../data/mosa-favicon.svg). |
| Typography | Self-hosted variable Manrope for app text, the wordmark and ecosystem labels; the font's SIL Open Font License is in [`frontend/public/fonts/OFL.txt`](../frontend/public/fonts/OFL.txt). |
| Melo mascot symbol | [`data/melo-mascot.svg`](../data/melo-mascot.svg) |
| Explanatory ecosystem scene (canonical SVG source) | [`docs/images/mosa-ecosystem.svg`](images/mosa-ecosystem.svg) |

### Interface type scale

Use the shared Tailwind text utilities for the interface: `text-micro` (11 px)
for dense annotations, `text-xs` (12 px) for labels, `text-card-meta` (13 px)
for compact card metadata, `text-sm` (14 px) for standard control and body
text, and the default `text-base` (16 px) for comfortable reading. Use larger
utilities for headings and prominent values. Avoid one-off pixel sizes in UI
markup; keep 11 px as the smallest routine text size. Icon labels remain visible
beside their symbols.

Use the Lucide Radar icon paired with lowercase **mosa** as the complete wordmark. Its accessible name is “mosa.” The wordmark may be paired with the tagline “Make sense of the stream.” Melo may be used as a supporting illustration but not as a substitute for the product logo.

The ecosystem sidebar uses Material Symbols Outlined at weight 300 for its stage icons, with a separate, original symmetrical reptile outline; the mark is not a depiction of Melo. The font glyphs are embedded as vector paths so the illustration renders consistently without an installed icon font. The icons are Apache-2.0 licensed; see [`data/material-symbols-license.txt`](../data/material-symbols-license.txt) and the [Google Material Symbols source](https://github.com/google/material-design-icons).

The app serves the Latin and Latin Extended variable WOFF2 subsets from its own
frontend assets, so browsers do not contact a font service. The standalone
wordmark and ecosystem SVGs embed the Latin subset so they render consistently
when opened outside the app. Font source: [Manrope on Google Fonts](https://fonts.google.com/specimen/Manrope), distributed under the SIL Open Font License.

## Colour schemes

The palette derives from the supplied ecosystem art and mascot. Warm grey and cream form the base, with restrained blue-grey for river and interactive accents; green is reserved for success states. A rendered, transparent panorama of mountains, hills, trees, sun, and river anchors the bottom of the application canvas. Tokens and theme-aware neutral/status palettes are centralized in `frontend/src/style.css` and applied across shared component utilities, charts, markdown, and dependency diagrams. System is the default. The appearance menu is available in the app header and login screen; it stores the choice as `mosa_theme` in browser local storage, with System following the operating system when no choice is saved.

The common canvas palette and spotlight live in `mosa/resources/theme.css`,
imported by `frontend/src/style.css` and embedded in the backend's standalone
startup page. Backend startup, frontend startup, sign-in and application pages
share the upper-left spotlight over a diagonal canvas gradient. A gradual
falloff and a very faint, tiled monochrome texture reduce visible colour
banding; the texture sits behind the interface, keeping text and panels crisp. The backend
page needs no frontend assets or ready API to show the theme. The HTML entry
point also loads the shared frontend stylesheet independently of the
application module. Both startup pages apply the saved theme, or System when
none is saved, before the first paint.

Boxed panels use the shared glass surface: 68% background opacity and 16px
backdrop blur in both themes. Nested boxes and padded callouts use the existing
canvas colour at 80% opacity, giving overlapping panels a darker inset tint
while retaining translucency. Peer cards retain the base glass surface.
Panel corners use a shared 10px radius and clip their fill to the rounded
padding edge, leaving the area outside the curve transparent. Panels cast
soft drop shadows; nested boxes use lighter, shorter shadows so their
elevation stays below the containing card. Menus keep their own elevation.
Dropdown menus use their own 64% opacity and 16px blur. Controls such as
buttons, chips, and form fields retain their interaction styling.
Light-theme secondary text and placeholders use a darker neutral than surface
and border ramps; action text uses a darker blue-grey. The toolbar's canvas
backlayer follows all four rounded corners, leaving their outside transparent.

Blue, cyan, sky, and teal utility shades resolve to a complete muted blue-grey scale in both themes, including the deep background fills used by panels and selected rows. Neutral `gray-850` surfaces use the warm raised-surface token instead of an unrelated blue slate. Indigo, purple, and violet share the muted plum scale; comparison highlights use a warm neutral surface. Green, amber, and red retain their success, caution, and risk meanings.

Dialog headers pair a Lucide symbol with the task title and a small stage cue from the mosa story—Pond, River, Ripples, or Downstream. The accent shifts by stage while dialog content remains on neutral surfaces.

Indigo, purple and violet use a muted plum scale for reviewer, priority and category states. Fuchsia uses a related subdued rose for agent-origin evidence, keeping that source distinguishable without the saturated pink-purple treatment.

| Token | Light | Dark | Use |
| --- | --- | --- | --- |
| `--mosa-ink` | `#3F4144` | `#F1EEE5` | Wordmark and strongest emphasis |
| `--mosa-teal` | `#687D81` | `#71878B` | Core identity colour |
| `--mosa-aqua` | `#A0B2B3` | `#AABBBD` | Radar mark and decorative highlights |
| `--mosa-water` | `#7B9195` | `#82999D` | Water and illustration accents |
| `--mosa-cream` | `#F4EBDC` | `#F4EBDC` | Warm neutral and illustration fill |
| `--mosa-amber` | `#9A6A34` | `#C99B53` | Restrained caution and mascot accent |
| `--mosa-canvas` | `#F1EFEA` | `#26282C` | Page background |
| `--mosa-surface` | `#FBF9F5` | `#303237` | Cards and panels |
| `--mosa-raised` | `#E6E3DC` | `#3B3C3F` | Raised surfaces |
| `--mosa-text` | `#3F4144` | `#F1EEE5` | Main text |
| `--mosa-muted` | `#6B6B67` | `#C6C3BC` | Secondary text |
| `--mosa-action` | `#5C737A` | `#A6B9BB` | Interactive elements and focus |
| `--mosa-info` | `#63797D` | `#B8C5C3` | Informational highlights and secondary emphasis |
| `--mosa-warning` | `#805521` | `#E4BC79` | Warning text/icon; pair with explicit text |

Semantic utility accents:

| Family | Light | Dark | Use |
| --- | --- | --- | --- |
| Indigo / purple / violet | `#76515E` | `#C1A4B3` | Reviewer, priority and category states |
| Fuchsia | `#8E5367` | `#D49EAF` | Agent-origin evidence |

### Colour scheme examples

These examples show the tokens in context: a page canvas, a card, a raised panel, primary and secondary text, an action button, and information and caution accents. Use the table above for exact token values; the sample cards are illustrative, not screenshots of a particular page.

![Side-by-side examples of the mosa light and dark colour schemes, with sample cards, text, buttons and palette swatches.](images/mosa-color-schemes.svg)

Use semantic tokens for new branded surfaces. Severity and finding-state hues remain tied to their meaning, with light-mode shades adjusted for readable text and surfaces. Never convey severity or state through colour alone. The colour system has not had a full browser contrast and visual review yet.

## Mascot: Melo

Melo is a curious, friendly young mosasaur. The name quietly echoes Melody, from the Pond → Melody Pond → River Song association; mosa itself is rooted in the Meuse/Mosa name. The Doctor Who relationship is private inspiration, not product property or endorsement. Avoid BBC/Doctor Who logos, character likenesses, quotes, episode imagery and distinctive costume details. Melo should read as an original marine reptile.

## Compatibility boundary

This branch renames product-owned identifiers to mosa, including configuration, `/mosa`, package/import names, database and dump fields, API properties, access-token prefixes, MCP identifiers and CycloneDX metadata. Old deployments and data are not compatible without a separate conversion; historical SQL migration contents remain unchanged to preserve their checksums. `Dependency-Track` remains the name of the external integration. See [ADR 0017](adr/0017-mosa-identity-and-identifier-rename.md).

## Trademark and intellectual-property note

“mosa” is evocative and has a geographic/biological association; this is not trademark clearance. Before public release, search relevant national and regional trademark registers and software/product channels, assess confusingly similar marks in intended classes and markets, and record the results with counsel as appropriate. Do not claim affiliation with or endorsement by the BBC, Doctor Who, a museum, or another source.

## References

See the [concept brief references](mosa-concept.md#references) for checked sources on Latin mosa/Meuse, mosasaur biology and etymology, Doctor Who relationship context, Dependency-Track and trademark-search guidance.
