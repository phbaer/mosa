---
type: Explanation
title: mosa concept
description: The pond ecosystem behind mosa's product identity.
---

# mosa concept

A pond ecosystem for open-source vulnerability reviews

CONCEPT NOTE  •  RESEARCH CHECKED 28 NOVEMBER 2026

mosa is an open-source, MIT-licensed workspace for reviewing Dependency-Track vulnerability findings across project versions. It brings evidence, team assessments and review history together so people can make consistent decisions and see what needs attention next. The pond ecosystem gives that work a memorable story: tributaries feed the stream, teams assess findings in the shared pond, and new context can send ripples through earlier decisions. Melo adds a friendly face. A recorded decision is not proof that an issue has been fixed.

> **Product name** mosa.
>
> **Tagline** Make sense of the stream.
>
> mosa helps software teams turn findings into clear, consistent review decisions. It is open source, built in the open, and welcomes anyone who wants to use or contribute.

## The idea in one view

![mosa river ecosystem infographic. The river carries vulnerability findings from tributaries through a shared pond assessment workspace, with Melo at the centre and possible decisions downstream.](images/mosa-ecosystem.svg)

Aligned to the supplied ecosystem reference. The artwork is conceptual, not a verified MOSA architecture; examples do not confirm current integrations, and decisions do not mean every finding is remediated. Numbered markers now connect the scene to the explanations in the legend.

The earlier version left the story mostly in a short top-line sequence and brief sidebar captions. It had no labels anchored to specific parts of the scene, so it read like the supplied infographic with its explanatory callouts removed. This revision adds scene markers, more specific definitions, and explicit boundaries around sources, reassessment and remediation. Its brighter open sky follows the supplied reference. The ecosystem artwork is maintained as an SVG source that can be imported into draw.io and rendered when needed. The product wordmark pairs the Lucide Radar icon with lower-case “mosa”; Melo remains a separate supporting character.

### Melo mascot symbol

![Melo, a friendly turquoise young mosasaur mascot symbol with a deep teal outline and amber eye accent](../data/melo-mascot.svg)

This standalone generated mark gives Melo a recognisable face for small placements such as onboarding, empty states and an optional avatar. The original image is retained; a cleaner high-resolution source is available as [high-resolution PNG source](../data/melo-mascot-source.png), with a deterministic fixed-palette colour trace from [VTracer 1.0.0-alpha.4](https://github.com/visioncortex/vtracer) as [SVG](../data/melo-mascot.svg). The SVG contains vector paths only on a transparent background, using the deep ink, teal, aqua, cream and amber mosa colours. It is an original supporting character asset, not the primary product logo or a Doctor Who character depiction.

## The narrative

Software risk information keeps moving. New advisories, component inventories, scanner results, policy signals and human discoveries can change what a team knows. mosa gives that moving information a place to be understood: a pond where people review evidence, assess context, record decisions and choose what happens next. Ripples represent the way new evidence can affect earlier assessments. The work downstream may be remediation, a documented exception, monitoring, or another justified disposition. mosa must never equate a recorded decision with a repaired vulnerability.

## Why mosa

mosa is an evocative short name connected to Mosasaurus, whose genus name refers to the Meuse River (Latin *Mosa*) near Maastricht. The Natural History Museum describes mosasaurs as marine reptiles, not dinosaurs, and explains the “Meuse lizard” derivation [1]. Etymonline traces the first element to Latin *Mosa*, the Meuse [6]. This gives the name a real geographic and natural history anchor. The name can stand on its own; it should not require users to know the etymology.

The name mosa evokes Mosasaurus and Latin *Mosa*, the Meuse. The tagline is “Make sense of the stream.”

### The name history

MOSA first stood for “Dependency Track Vulnerability Processor”; during a later transition it was reinterpreted as “Does This Violate Policy?” This history comes from the product owner. It is distinct from the current product name mosa.

### A useful biological reference

Mosasaurus was a large extinct marine reptile from the Late Cretaceous. Mosasaurs were aquatic squamates related to the broader lizard-and-snake group; paleontologists continue to refine their relationships. The Natural History Museum describes a tail-driven swimming adaptation and the uncertainty around exact family relationships [1]. For design, use the animal as a hint of curiosity, adaptability and aquatic life, not as a claim that mosa is a dinosaur, a predator, or a scientific authority.

## The Doctor Who layer

The sequence Amy Pond → Melody Pond → River Song is a fictional relationship reveal in Doctor Who: Melody is Amy and Rory’s daughter, and River Song is Melody’s later identity. The BBC’s official Doctor Who site episode entry for “A Good Man Goes to War” identifies Amy Pond and River Song in the story [2]; the reveal itself is a narrative detail. The connection adds a private layer for fans, but mosa must remain legible to people who have never seen the show.

Use this reference only as background inspiration. Avoid Doctor Who logos, character likenesses, quotations, episode imagery, distinctive costume elements, or product naming that suggests endorsement or affiliation. “Melo” is a subtle sound association with Melody, not a representation of the character.

## The pond as the centre

| Element | Meaning in the mosa story | Product communication guardrail |
| --- | --- | --- |
| Pond | The team’s focused place to review evidence, collaborate and make decisions. | Do not imply findings are contained, neutralized or automatically fixed. |
| River | The continuing movement of new and changing security information. | Avoid “all vulnerabilities flow through mosa” unless the integration coverage proves it. |
| Tributaries | Independent sources that contribute findings or context. | Use “Integrations” or “Sources” in UI. Tributary is a metaphor; use familiar product labels. |
| Ripples | New evidence or changes that may affect assessments, priorities or people. | Describe the actual trigger and affected state; never imply every change is propagated instantly. |
| Downstream | The next human or automated action after assessment. | Name the outcome precisely: fix, accept, monitor, investigate, or defer with rationale. |
| Melo | A small aquatic companion that makes complex work more approachable. | Mascot supports comprehension and empty states; it does not replace status text or accessibility labels. |

## Nomenclature

| Name | Recommended use | Origin and explanation |
| --- | --- | --- |
| mosa | Application and ecosystem name | Derived by association from Mosasaurus and Latin *Mosa*, the Meuse. Availability is not established. |
| Pond | Core story metaphor | Amy Pond reference plus the natural image of a calm place for reflection. Use as the conceptual centre, not necessarily as a feature label. |
| River | Story term | A continuous flow of incoming and changing findings; also a subtle River Song reference. |
| Tributaries | Story term / integrations concept | Smaller streams joining a larger river. In user-facing navigation prefer Integrations, Sources or Data sources. |
| Ripples | Change propagation / notifications metaphor | Surface waves from a disturbance. Use only where the product can explain what changed and what was affected. |
| Downstream | Actions and outcomes | What follows an assessment. Prefer explicit verbs in UI for clarity. |
| Melo | Mascot name | A shortened, friendly echo of Melody; also fits a small mosasaur character. Present as original character design, not Doctor Who character art. |

## Selected tagline

**Make sense of the stream.** It is concise, points to the flow of findings and context, and does not promise remediation. Avoid claims such as “stop vulnerabilities,” “secure by default,” “everything fixed,” or “one source of truth” unless evidence, product scope and operational controls support them.

## Visual identity

| System | Direction |
| --- | --- |
| Logo | Pair the existing Lucide Radar icon with the lower-case word “mosa.” Keep the mascot and tagline separate. Use deep ink for contrast on light sky. |
| Palette | Deep blue-green for trust and legibility; clear teal for water and action; warm amber as a restrained Melo accent. Maintain tested contrast in all states. |
| Shape language | Concentric arcs for ripples; branching lines for source paths; a stable central pool for workspace. Avoid dense maps that look like a literal network topology. |
| Typography | Humanist sans serif with clear numerals and strong small-size rendering. Keep status and severity hierarchy stronger than decorative elements. |

### Light and dark colour tokens

The tokens below follow the selected scene’s muted sage and olive foliage, dusty blue-green water, warm cream light, limestone and restrained ochre. Keep surfaces calm and warm, with readable deep green-charcoal text; use teal for interaction and reserve ochre for caution and small accents. Check text and controls against their actual surface; never rely on colour alone for severity or workflow state. The [mosa guide](mosa-guide.md#colour-scheme-examples) includes side-by-side light and dark examples with the palette swatches.

| Token | Light theme | Dark theme | Use |
| --- | --- | --- | --- |
| Canvas | `#F4F1E7` | `#192725` | Main application background |
| Surface | `#FCFAF4` | `#223330` | Cards and primary panels |
| Raised surface | `#E8E5D8` | `#2B3D39` | Nested sections and hoverable containers |
| Primary text | `#263B39` | `#F2EFDF` | Headings and essential content |
| Secondary text | `#536660` | `#C2C9BA` | Supporting copy and labels |
| Action | `#3F6C65` | `#98B9A8` | Primary actions, links and focus treatment |
| Accent | `#37696B` | `#A5C9C5` | Informational highlights and secondary emphasis |
| Warning | `#805521` | `#E4BC79` | Warning accent; pair with explicit text/icon |

| Shared identity colour | Hex | Guidance |
| --- | --- | --- |
| Deep ink | `#263B39` | Strong text on light surfaces |
| Deep teal | `#496F68` | Primary action colour in light mode |
| Muted aqua | `#769C91` | Decorative radar mark; use dark text on filled controls |
| Dusty water | `#638D8D` | Illustrative water and secondary accent |
| Warm cream | `#F4EBD9` | Warm neutral and panel accent |
| Ochre | `#C99B53` | Restrained highlight and mascot detail |

The primary text, secondary text, action, accent and warning tokens above were checked against the canvas, surface and raised surface in both themes; each pairing is at least 4.6:1 (normal-text WCAG AA target: 4.5:1). These are starting design tokens, not a completed accessibility audit. Verify every actual text/control pairing, keyboard focus visibility, disabled states and colour-independent status cues during implementation.
| Melo | Original stylized juvenile mosasaur, friendly and observant rather than toothy or threatening. Use a small set of poses for onboarding, empty states and success feedback; never communicate status by colour or image alone. |
| Motion | Short, low-amplitude ripple motion only where useful. Respect reduced-motion settings and do not animate critical alerts. |

## Voice and interface language

mosa should sound polished, direct and evidence-led, with a friendly spark. Explain the practical benefit first, be honest about uncertainty, and give people a useful next step. Make the project feel welcoming to individual contributors, maintainers and teams. Keep humor light and put most of it in Melo and illustrations. Keep everyday labels familiar even when the metaphor gives the mosa’s personality.

| Prefer in the interface | Use in the mosa story |
| --- | --- |
| Projects, Components, Findings, Vulnerabilities | Pond, River |
| Integrations, Data sources, Import | Tributaries |
| Changes, Notifications, Activity | Ripples |
| Actions, Remediation, Decisions | Downstream |
| Review status, Analysis state, Rationale | Ecosystem health only when precisely defined |

| Status language  A finding may be open, under review, accepted with rationale, monitored, or remediated. Only call it remediated when the underlying issue is verified as fixed according to the product’s actual evidence model. |
| --- |

## Optional Dependency-Track relationship

The current application imports findings from Dependency-Track and supports a local database and exports. Describe this integration accurately and mention additional sources only when implemented. Dependency-Track documents its BOM-centred component analysis, triage, APIs and integrations [3]. This supports the tributary metaphor; it does not mean every source is connected or every finding is covered.

## Trademark and intellectual property

This brief is not legal clearance. Before public launch, search mosa, Melo, candidate logos and confusingly similar marks in target markets and software/service classes. WIPO recommends searching its Global Brand Database and national or regional registers; it notes that database coverage can be incomplete [4]. Have counsel assess marks, domains, copyright and character association. Keep the Doctor Who influence private and referential; do not use BBC-owned marks or artwork as product identity. The biological etymology does not establish that “mosa” is available for software.

## Research references

[1] Natural History Museum, “What is a mosasaur? Facts about Mosasaurus and its relatives”. Etymology, classification, aquatic biology and remaining scientific uncertainty; accessed 28 Nov 2026. https://www.nhm.ac.uk/discover/what-is-a-mosasaur.html

[2] DoctorWho.tv, “River Song”. Official character page stating River Song was born Melody Pond to Amy Pond and Rory Williams; accessed 28 Nov 2026. https://www.doctorwho.tv/characters/river-song

[3] Dependency-Track documentation, v5 overview. Official project documentation for BOM-centred component analysis, vulnerability triage, APIs and integrations; accessed 28 Nov 2026. https://docs.dependencytrack.org/

[4] WIPO, Global Brand Database. Official guidance on trademark database coverage and further national/regional searches; accessed 28 Nov 2026. https://www.wipo.int/en/web/global-brand-database

[5] WIPO, Search before filing an international trademark application. Official guidance on similarity searches in target markets; accessed 28 Nov 2026. https://www.wipo.int/en/web/madrid-system/how_to/search/index

[6] Etymonline, “Mosasaurus” etymology. Secondary etymology source tracing the first element to Latin *Mosa*, the Meuse; accessed 28 Nov 2026. https://www.etymonline.com/word/mosasaurus
