-- Package-to-product mapping (ADR 0030). cpe_products indexes the vendor and product
-- pairs of every NVD record (one row per distinct pair, withdrawn records excluded);
-- package_product_map derives, from the OSV and GHSA CVEs of each package, which
-- vendor and product NVD names for them. Both are filled here from the stored bodies
-- and then kept current by the mirror (cpe_products on each NVD write, the map after
-- each sync pass). The SQL below is the same as mosa/matcher/product_map.py.
CREATE TABLE cpe_products (
    source TEXT NOT NULL,
    advisory_id TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (source, advisory_id, vendor, product),
    FOREIGN KEY (source, advisory_id) REFERENCES advisories (source, advisory_id) ON DELETE CASCADE
);

CREATE INDEX cpe_products_by_product ON cpe_products (product, vendor);

CREATE TABLE package_product_map (
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    vendor TEXT NOT NULL,
    product TEXT NOT NULL,
    support INTEGER NOT NULL,
    total INTEGER NOT NULL,
    PRIMARY KEY (ecosystem, name, vendor, product)
);

INSERT OR IGNORE INTO cpe_products (source, advisory_id, vendor, product)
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
  AND substr(r3, 1, instr(r3, ':') - 1) NOT IN ('', '*', '-');

INSERT INTO package_product_map (ecosystem, name, vendor, product, support, total)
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
GROUP BY p.ecosystem, p.name, p.vendor, p.product, t.total;
