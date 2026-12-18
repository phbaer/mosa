# mCVAF level 1 backtest

**Status: evidence for revision 0.5, level 1 only.** Run on 18 December 2026
with [scripts/mcvaf_backtest.py](../../scripts/mcvaf_backtest.py) and the KEV
catalog version 2026.12.16. It checks how the public baseline of the
[formal framework](../mCVAF-formal-framework-specification.md) orders
vulnerabilities. Levels 2 and 3 and the domain profiles are not covered.

## Question

Does level 1 bring the vulnerabilities that are later exploited to the top
better than CVSS or EPSS alone, using only facts that were public at the time?

## Method

- **Snapshot.** For a date T0, the population is every CVE published from
  2021 up to T0 that was not yet in KEV. The facts are the ones known at T0:
  the EPSS scores of that day, the NVD CVSS base scores (primary score first,
  v3.1 before v4.0 before v2), and Vulnrichment SSVC records dated before T0.
  Vulnrichment records without a date are ignored.
- **Ground truth.** A CVE counts as a hit if CISA added it to KEV after T0, up
  to December 2026.
- **Orderings.** CVSS score; CVSS rating with random order inside a rating;
  EPSS; and the mCVAF level 1 priority with random order inside a priority, or
  with the DEC-04 ordering inside a priority. Each is evaluated under the
  revision 0.4 rules and the revision 0.5 rules.
- **Measure.** Recall at depth k: the share of all hits among the first k CVEs
  of an ordering. Also the size and hit rate of each priority class.
- **Dates.** T0 = 1 June 2024 (EPSS model v2023.03.01), 1 June 2025 and
  1 December 2025 (both EPSS model v2025.03.14).

Rule sets:

| Rule set | Possible from EPSS | SSVC Automatable *yes* raises Unlikely to Possible | SSVC Exploitation *public PoC* raises Unlikely to Possible |
|---|---|---|---|
| Revision 0.4 | 0.01 | Yes | Yes |
| Revision 0.5 | 0.05 | No; sorts within a priority | No; sorts within a priority |

Both use Likely from EPSS 0.10, Exploited for KEV or SSVC *active*, and the
priority table of section 4.4.

## Results

Recall in the top 2,500 CVEs, about 2 % of each population:

| Ordering | 2024-06 | 2025-06 | 2025-12 |
|---|---|---|---|
| CVSS score | 7 % | 10 % | 10 % |
| CVSS rating | 6 % | 5 % | 7 % |
| EPSS | 26 % | 33 % | 24 % |
| mCVAF 0.4, DEC-04 order | 26 % | 40 % | 31 % |
| mCVAF 0.5, DEC-04 order | 32 % | 40 % | 31 % |

Recall in the top 25,000 CVEs, about 20 %:

| Ordering | 2024-06 | 2025-06 | 2025-12 |
|---|---|---|---|
| CVSS score | 54 % | 42 % | 38 % |
| EPSS | 62 % | 65 % | 53 % |
| mCVAF 0.4, DEC-04 order | 68 % | 60 % | 53 % |
| mCVAF 0.5, DEC-04 order | 69 % | 68 % | 58 % |

Priority classes under revision 0.5, as share of the population, share of all
hits and hit rate:

| Class | 2024-06 | 2025-06 | 2025-12 |
|---|---|---|---|
| P1 | 0.5 %, 15 %, 3.1 % | 1.2 %, 30 %, 1.6 % | 1.2 %, 28 %, 1.1 % |
| P2 | 0.6 %, 7 %, 1.2 % | 1.7 %, 16 %, 0.61 % | 1.7 %, 8 %, 0.24 % |
| P3 | 14 %, 26 %, 0.18 % | 14 %, 14 %, 0.07 % | 14 %, 21 %, 0.07 % |
| P4 | 39 %, 42 %, 0.11 % | 37 %, 28 %, 0.05 % | 36 %, 31 %, 0.04 % |
| P5 | 46 %, 10 %, 0.02 % | 47 %, 12 %, 0.02 % | 47 %, 13 %, 0.01 % |

Under revision 0.4, P2 held 2.4 %, 9.5 % and 10 % of the population, and on
the last date its hit rate (0.04 %) was below that of P3 (0.09 %).

## Findings

1. **Level 1 orders far better than CVSS.** The top 2 % holds three to five
   times as many later-exploited CVEs as the CVSS ordering. In the top 2 %,
   level 1 matches or beats EPSS alone. Around the top 5–10 % it is close to
   EPSS and sometimes slightly behind; in the top 20 % revision 0.5 is ahead
   of EPSS on every date. It also ranks by severity, which this measure does
   not reward: a Medium vulnerability with a high EPSS score ranks below a
   Critical one.
2. **P1 is the strongest class.** It holds about 1 % of the CVEs, 15–30 % of
   the hits and a hit rate 20 to 30 times the average. Vulnrichment SSVC
   *active* is an early signal: of the CVEs it marked before they were in KEV,
   7 of 11, 10 of 14 and 11 of 15 were added to KEV later.
3. **Automatable and public PoC carry no signal for exploitation.** Raising
   Unlikely to Possible for either of them more than doubled the Possible
   class without adding hits. Under revision 0.5, Possible holds about 1–2 %
   of the population and the hit rates fall from P1 to P5 on every date.
4. **The useful EPSS thresholds depend on the EPSS model.** Hit rate by EPSS
   band at T0:

   | EPSS band | 2024-06 (v2023) | 2025-06 (v2025) | 2025-12 (v2025) |
   |---|---|---|---|
   | below 0.001 | 0.05 % | 0.02 % | 0.02 % |
   | 0.001–0.003 | 0.10 % | 0.04 % | 0.02 % |
   | 0.003–0.01 | 0.19 % | 0.07 % | 0.05 % |
   | 0.01–0.03 | 0.62 % | 0.06 % | 0.09 % |
   | 0.03–0.05 | 0 % (355 CVEs) | 0.17 % | 0.04 % |
   | 0.05–0.10 | 1.0 % | 0.35 % | 0.19 % |
   | 0.10–0.30 | 0.72 % | 0.46 % | 0.33 % |
   | 0.30 and above | 2.2 % | 1.1 % | 0.66 % |

   Under the 2023 model the band from 0.01 already stood out; under the 2025
   model the bands up to about 0.05 hardly differ. EPSS thresholds therefore
   belong to a model version and have to be recalibrated when FIRST releases
   a new model ([L1-09](../mCVAF-specification-en.md#2-level-1-public-baseline)).
5. **Most exploited vulnerabilities were new.** 80–83 % of the KEV additions
   after each T0 had a CVE year of T0 or later. Only 72–84 per window came
   from the evaluated backlog. How quickly a KEV listing becomes P1 across all
   affected releases matters more than the order of the backlog, so the
   formal framework adds this reaction time as a measure (section 6).
6. **Public facts cannot find everything.** Under revision 0.5, 49–74 % of the
   later-exploited backlog CVEs were Unlikely at T0. No public ordering finds
   them early; they depend on the Exploited path once they are listed, and,
   in regulated domains, on the minimum threat class.

## Limitations

- **Few hits.** 72–84 hits per date; single percentages vary by several
  points. The findings above are patterns that hold on all three dates.
- **KEV is a proxy.** It records exploitation that CISA confirmed, mostly in
  products of large vendors and network appliances. Libraries in SBOMs,
  medical devices and industrial controllers are rare in it. For a
  manufacturer's component findings the base rate is lower and P1 will often
  be empty.
- **Exploitation is not importance.** Safety impact, health data and the
  floors of the domain profiles cannot be measured this way; they need the
  reviewer comparison of the formal framework, section 6.
- **Current CVSS data.** NVD scores are today's, not those known at T0, and
  some were added or changed later. Vulnrichment records are dated and
  filtered.
- **Population.** CVEs from 2021 on; older CVEs, which account for 6–9 % of
  the KEV additions, are not evaluated.
- **No context.** Level 2, level 3, floors and the minimum threat class are not
  applied. Their effect has to be measured on real findings.

## Reproduce

```sh
python3 -I scripts/mcvaf_backtest.py --download DATA_DIR 2024-06-01 2025-06-01 2025-12-01
```

The download is about 55 MB: the KEV catalog from
[cisagov/kev-data](https://github.com/cisagov/kev-data), EPSS snapshots from
the EPSS data service and yearly NVD feeds from
[fkie-cad/nvd-json-data-feeds](https://github.com/fkie-cad/nvd-json-data-feeds).
Later KEV and NVD versions change the numbers slightly. Ties inside a class
are broken by a fixed random seed (`--seed`).
