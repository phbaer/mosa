---
type: Decision
title: 'ADR 0023: Dependency-Track transport'
description: Private CA trust and an explicit plaintext option for Dependency-Track.
---

# ADR 0023 – Dependency-Track transport

Decision status is proposed. Implementation is present in the working tree.

Some deployments serve Dependency-Track over TLS with a private CA or expose
only an internal HTTP listener. The default must protect the API key and
assessment data across independently operated networks.

Keep HTTPS as the packaged default. Extend Dependency-Track HTTPS trust to
installed CAs and the operator's Requests bundle when no explicit HTTPX trust
override is configured. Permit plaintext only through the Dependency-Track
opt-in. Requiring a TLS proxy for every internal HTTP listener would keep
transport encrypted but require additional deployment infrastructure.
Accepting HTTP whenever the URL selects it would make a scheme typo enough
to send the key in plaintext.

The operator owns the configured trust roots and network isolation.
Confirm the policy with verified private-CA connections, rejection of
untrusted peers, and checks for explicit HTTP opt-in and URL userinfo rejection.
See the [configuration](../configuration.md#dependency-track-transport) and
[threat model](../threat-model/README.md).
