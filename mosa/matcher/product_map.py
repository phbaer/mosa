"""The package-to-product mapping: which NVD vendor and product a package's CVEs name (ADR 0030).

OSV and GHSA name a package by ecosystem and name, and NVD names a product
by vendor and product in CPE. Neither names the other. The mapping is
derived from the mirror itself: a CVE that OSV lists for a package and that
NVD lists with exactly one vendor:product pair counts as one observation of
that pair for the package. A pair is used only when it is well supported:
at least ``MIN_SUPPORT`` such CVEs, and at least ``MIN_SHARE`` of the
package's observed CVEs.

The thresholds come from a hold-out test on the mirror of 2026-12-15: the
mapping was derived from one half of the CVEs (split by a hash of the id) and
scored against the single NVD product of the other half. With three training
CVEs and a share of 0.8, 97.5% of the held-out CVEs that got a prediction
agreed with NVD, and 58% of them got one at all. The agreement is with NVD's
own labelling, not with an independent truth.
"""

from __future__ import annotations

import re

MIN_SUPPORT = 3
MIN_SHARE = 0.8

# An unescaped colon separates the components of a CPE 2.3 formatted string.
_UNESCAPED_COLON = re.compile(r"(?<!\\):")
_ANY = ("*", "-", "")


def cpe_vendor_product(criteria: str) -> tuple[str, str] | None:
    """The vendor and product of a CPE 2.3 criteria string, or None when either is a wildcard or
    the string has escapes. Escaped names are not mapped: the SQL that fills the index skips them
    too, so both sides agree on what is indexed."""
    if not isinstance(criteria, str) or not criteria.startswith("cpe:2.3:") or "\\" in criteria:
        return None
    parts = _UNESCAPED_COLON.split(criteria)
    if len(parts) < 6:
        return None
    vendor, product = parts[3], parts[4]
    if vendor in _ANY or product in _ANY:
        return None
    return vendor, product


# The index of NVD vendor and product pairs, one row per distinct pair of a record.
# The same rule as ``cpe_vendor_product``, written in SQL: the text after ``cpe:2.3:``
# is split at its first three colons, and a criteria with a backslash is skipped.
CPE_PRODUCTS_SQL = """
WITH criteria AS (
    SELECT a.source, a.advisory_id, json_extract(j.value, '$[0]') AS c
    FROM advisories a, json_each(a.body, '$.cpes') j
    WHERE a.source = 'nvd' AND a.withdrawn IS NULL
), rest AS (
    SELECT source, advisory_id, substr(c, 9) AS r FROM criteria
    WHERE c LIKE 'cpe:2.3:%' AND instr(c, char(92)) = 0
), vendor_part AS (
    SELECT source, advisory_id, substr(r, instr(r, ':') + 1) AS r2 FROM rest WHERE instr(r, ':') > 0
), product_part AS (
    SELECT source, advisory_id, substr(r2, 1, instr(r2, ':') - 1) AS vendor,
           substr(r2, instr(r2, ':') + 1) AS r3
    FROM vendor_part WHERE instr(r2, ':') > 0
)
SELECT DISTINCT source, advisory_id, vendor, substr(r3, 1, instr(r3, ':') - 1) AS product
FROM product_part
WHERE instr(r3, ':') > 0 AND vendor NOT IN ('', '*', '-')
  AND substr(r3, 1, instr(r3, ':') - 1) NOT IN ('', '*', '-')
"""

# The mapping: for each package, each vendor and product pair that the
# package's OSV or GHSA CVEs name in NVD, with the number of CVEs that support
# it and the number of the package's CVEs that NVD names with one product.
PACKAGE_PRODUCT_MAP_SQL = """
WITH single AS (
    SELECT ai.identifier AS cve, MIN(cp.vendor) AS vendor, MIN(cp.product) AS product
    FROM cpe_products cp
    JOIN advisory_identifiers ai ON ai.source = cp.source AND ai.advisory_id = cp.advisory_id
    WHERE cp.source = 'nvd' AND ai.identifier LIKE 'CVE-%'
    GROUP BY ai.identifier
    HAVING COUNT(DISTINCT cp.vendor || ':' || cp.product) = 1
), packaged AS (
    SELECT DISTINCT p.ecosystem, p.name, ai.identifier AS cve
    FROM affected_packages p
    JOIN advisory_identifiers ai ON ai.source = p.source AND ai.advisory_id = p.advisory_id
    WHERE p.source LIKE 'osv:%' AND ai.identifier LIKE 'CVE-%'
), pairs AS (
    SELECT k.ecosystem, k.name, s.vendor, s.product, k.cve
    FROM packaged k JOIN single s ON s.cve = k.cve
), totals AS (
    SELECT ecosystem, name, COUNT(DISTINCT cve) AS total FROM pairs GROUP BY ecosystem, name
)
SELECT p.ecosystem, p.name, p.vendor, p.product,
       COUNT(DISTINCT p.cve) AS support, t.total AS total
FROM pairs p JOIN totals t ON t.ecosystem = p.ecosystem AND t.name = p.name
GROUP BY p.ecosystem, p.name, p.vendor, p.product, t.total
"""
