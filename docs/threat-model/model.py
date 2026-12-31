# /// script
# requires-python = ">=3.14,<3.15"
# dependencies = ["pytm==1.3.1"]
# ///
"""Run with uv. Default output is the rule inventory; --dfd emits Graphviz."""
import csv
import sys

from pytm import (
    TM,
    Actor,
    Boundary,
    Dataflow,
    Datastore,
    ExternalEntity,
    Process,
    Server,
)

model = TM("mosa")
model.description = "Worst-case public production deployment, including direct API exposure, shared storage, archive publication and remote builds."
clients = Boundary("Client devices")
internet = Boundary("Public Internet")
runtime = Boundary("Publicly reachable application network")
volume = Boundary("Operator-managed storage")
providers = Boundary("Independently operated services")
build = Boundary("Build environment")

outsider = Actor("Unauthenticated Internet user", inBoundary=internet)
browser = Actor("Analyst, reviewer or sysadmin browser", inBoundary=clients)
agent = Actor("External MCP client", inBoundary=clients)
ci = Actor("CI pipeline holding the sbom:upload token of an automation user", inBoundary=clients)
operator = Actor("Deployment operator", inBoundary=clients)
ingress = Server("Published nginx listener", inBoundary=runtime)
api = Server("mosa API, MCP and workers", inBoundary=runtime, usesSessionTokens=True)
api.controls.authenticatesSource = True
api.controls.authorizesSource = True
api.controls.implementsServerSideValidation = True
api.controls.checksInputBounds = True
state = Datastore("Assessments, evidence, identities and settings", inBoundary=volume,
                  storesSensitiveData=True, storesPII=True, hasWriteAccess=True)
logs = Datastore("Container runtime logs", inBoundary=volume, isSQL=False, storesSensitiveData=True)
archives = Datastore("Dumps and expanded project archives", inBoundary=volume,
                     isSQL=False, storesSensitiveData=True, storesPII=True)
backup = Process("Offline restore and online backup", inBoundary=runtime)
maintenance = Process("System statistics, timers and scheduled VACUUM", inBoundary=runtime)
system_state = Datastore("Timer overrides, vacuum policy and rebuild history", inBoundary=volume, isSQL=False, hasWriteAccess=True)
publisher = Process("Optional archive Git publisher", inBoundary=runtime)
builder = Process("Container build", inBoundary=build)
workspace = Datastore("Build checkout", inBoundary=build, isSQL=False)
sboms = Datastore("Uploaded SBOMs and assembled direct project SBOMs", inBoundary=volume,
                  isSQL=False, storesSensitiveData=True)
assembly = Process("SBOM upload validation and assembly", inBoundary=runtime)
feed_store = Datastore("SQLite project matches and finding ownership", inBoundary=volume, isSQL=True, storesSensitiveData=True)
signature_check = Process("Detached OpenPGP check of WID documents: gpg in a private home, bundled pinned keyring", inBoundary=runtime)
idp = ExternalEntity("OIDC provider", inBoundary=providers, inScope=False)
dt = ExternalEntity("Dependency-Track", inBoundary=providers, inScope=False)
feeds = ExternalEntity("CISA KEV and Vulnrichment feeds", inBoundary=providers, inScope=False)
epss = ExternalEntity("FIRST EPSS feed", inBoundary=providers, inScope=False)
advisory_feeds = ExternalEntity("OSV, NVD, EUVD and BSI WID advisory feeds (fixed HTTPS hosts)", inBoundary=providers, inScope=False)
remote = ExternalEntity("Configured archive Git remote", inBoundary=providers, inScope=False)
registry = ExternalEntity("OCI registry", inBoundary=providers, inScope=False)

okf_check = Process("OKF documentation conformance check", inBoundary=build)
okf_upstream = ExternalEntity("Official OKF Git repository", inBoundary=providers, inScope=False)
pypi = ExternalEntity("PyPI", inBoundary=providers, inScope=False)


def flow(source, sink, label, protocol):
    edge = Dataflow(source, sink, label, protocol=protocol)
    if protocol in {"HTTPS", "SSH"}:
        edge.controls.isEncrypted = True
    return edge


# Adverse deployment assumptions, including paths introduced by the operator.
flow(outsider, ingress, "Reach public proxy", "HTTP")
flow(outsider, api, "Reach directly published API and MCP listener", "HTTP")
flow(api, outsider, "Reject unauthenticated access to protected routes", "HTTP")
flow(archives, outsider, "Disclose unencrypted dump through public file share", "File share")
flow(outsider, state, "Alter live files through misconfigured writable share", "File share")
flow(remote, outsider, "Read encrypted archive snapshots from public Git repository", "HTTPS")
flow(registry, outsider, "Pull publicly distributed image", "HTTPS")
flow(browser, ingress, "Session cookie, reviews, settings and cleanup requests", "HTTP")
flow(agent, ingress, "MCP token, team drafts and evidence attachments", "HTTP")
flow(ingress, api, "Forward requests to application", "HTTP")
flow(api, ingress, "Serve UI, findings, attachments and event streams", "HTTP")
flow(ingress, browser, "Display portfolio, identity and sysadmin-only connected users", "HTTP")
flow(ingress, agent, "Return MCP results", "HTTP")
flow(browser, idp, "Sign in and authorize browser session", "HTTPS")
flow(idp, browser, "Redirect with authorization code and state", "HTTPS")
flow(api, idp, "Discover identity provider and exchange authorization code", "HTTPS")
flow(idp, api, "Return keys and identity claims", "HTTPS")
flow(api, dt, "Read projects and export source assessments using an API key with optional participant email and MCP agent labels. Hold unresolved legacy destinations for reconciliation", "HTTPS")
flow(dt, api, "Return portfolio and export acknowledgements", "HTTPS")
flow(api, feeds, "Retrieve KEV catalog or CVE enrichment", "HTTPS")
flow(feeds, api, "Return advisory metadata", "HTTPS")
flow(api, epss, "Retrieve daily EPSS bulk feed", "HTTPS")
flow(epss, api, "Return EPSS scores for ranking", "HTTPS")
flow(api, state, "Persist assessments, tokens, evidence or remove eligible retired file", "Filesystem")
flow(operator, api, "Configure Dependency-Track CA trust or permit plaintext on a trusted network", "Container configuration")
flow(api, dt, "Send Dependency-Track API key and assessment data with HTTP opt-in", "HTTP")
flow(dt, api, "Return portfolio and export acknowledgements with HTTP opt-in", "HTTP")
flow(api, advisory_feeds, "Scheduled and on-request sync of public advisory feeds: fixed HTTPS URLs, no component data, redirects refused, each body read in chunks up to a size limit; NVD and WID downloads are checked against their published hash, OSV and EUVD publish none", "HTTPS")
flow(advisory_feeds, api, "Return advisory records or changes since the last sync, with descriptions, CWE ids, CPE criteria, product names and links that the UI shows as text (feed links kept only when http or https)", "HTTPS")
flow(api, sboms, "Store the local advisory mirror and per-input revision history in its own database file", "Filesystem")
flow(api, sboms, "Match direct project components against the local advisory mirror; no outbound request", "Filesystem")
flow(sboms, api, "Sync scheduler reads the assembled SBOM and the matched findings of a direct version, as it reads a Dependency-Track version; no outbound request", "Filesystem")
flow(api, state, "Store findings, vulnerability records, SBOM and analyses of a direct version; remove them when the version is deleted; record its assessments, which are exported to no other system", "Filesystem")
flow(state, api, "Read a managed BOM for synchronization and original findings for comparison with the persisted match", "Filesystem")
flow(operator, api, "Test stacks only: OSV records from the directory MOSA_ADVISORY_TEST_DATA names are read into the advisory mirror without an origin check; a packaged image refuses to start with the variable", "Filesystem")
flow(api, signature_check, "Pass a downloaded WID document and its signature to gpg; the document is untrusted input to the parser", "subprocess")
flow(signature_check, api, "Return the pinned signer fingerprint or a verification failure", "subprocess")
flow(api, state, "Commit assessments and history atomically, queue remote changes only, persist tokens and evidence or remove eligible retired files", "Filesystem")
flow(state, api, "Read assessment, identity and configuration data", "Filesystem")
flow(api, logs, "Emit request diagnostics and application errors", "stderr")
flow(ingress, logs, "Emit proxy timing and errors", "stdout and stderr")
flow(logs, operator, "Inspect container logs", "Container runtime")
flow(api, archives, "Write scheduled backup or project archive", "Filesystem")
flow(archives, api, "Read archive for reviewer preview or import", "Filesystem")
flow(operator, backup, "Select dump and invoke restore or export", "Local CLI")
flow(api, backup, "Queue sysadmin restore in private supervisor control database", "Filesystem")
flow(backup, api, "Stop worker and restart after offline replacement", "Process control")
flow(state, backup, "Snapshot database and configuration", "Filesystem")
flow(backup, archives, "Write portable dump or private pre-update cold backup", "Filesystem")
flow(archives, backup, "Read dump for offline validation", "Filesystem")
flow(backup, state, "Restore verified instance records", "Filesystem")
flow(api, maintenance, "Sysadmin timer, policy and VACUUM requests; background timer loops", "Internal call")
flow(maintenance, state, "Read page and row statistics; VACUUM the local databases", "Filesystem")
flow(maintenance, system_state, "Save timer overrides, vacuum policy and rebuild results", "Filesystem")
flow(system_state, maintenance, "Read timer overrides and policy at each cycle", "Filesystem")
flow(archives, publisher, "Read expanded archive tree", "Filesystem")
flow(operator, publisher, "Supply dedicated deploy key, host pins and public encryption recipient", "Container configuration")
flow(publisher, remote, "Publish encrypted archive commit to configured remote", "SSH")
flow(workspace, builder, "Supply allowlisted build inputs", "Filesystem")
flow(workspace, okf_check, "Read documentation bundle and dependency lock", "Filesystem")
flow(okf_upstream, okf_check, "Supply validator from a pinned Git commit", "HTTPS")
flow(pypi, okf_check, "Supply hash-locked PyYAML distribution", "HTTPS")
flow(okf_check, builder, "Gate image build on documentation conformance", "CI job result")
flow(builder, registry, "Publish built image", "HTTPS")
flow(browser, ingress, "Read or change assessment ticket settings in a sysadmin session", "HTTPS")
flow(state, api, "Read assessment ticket settings for server-side enforcement", "Filesystem")
flow(ci, ingress, "Upload CycloneDX SBOM with a token bound to the project and SBOM root, any or one version of it", "HTTPS")
flow(browser, ingress, "Upload an SBOM, remove an upload, a version or a whole direct project (sysadmin only), or edit or reset a root mosa created, of a direct project in a reviewer or sysadmin session", "HTTPS")
flow(ingress, ci, "Return upload result or refusal", "HTTPS")
flow(api, assembly, "Validate root grant, upload limits and retained-byte quotas", "HTTP")
flow(assembly, api, "Return accepted source or validation error", "HTTP")
flow(assembly, sboms, "Persist raw upload with its root key, digest, source hint and uploader; delete uploads or a project; store root edits; rewrite assembled SBOM", "Filesystem")
flow(sboms, assembly, "Read stored uploads to assemble a direct project", "Filesystem")
flow(sboms, backup, "Snapshot direct projects, every uploaded SBOM and the root edits for the instance dump", "Filesystem")
flow(backup, sboms, "Restore direct projects and uploaded SBOMs from a verified dump", "Filesystem")
flow(sboms, archives, "Write the uploads as received, their uploaders and the root edits of a direct version into its project archive: reviewer export or scheduled snapshot", "Filesystem")
flow(archives, assembly, "Apply the project archive of a direct project in a reviewer session: each archived upload is checked against its digest and validated like a new upload; creating the project needs a sysadmin", "Filesystem")
flow(browser, ingress, "Mark an automation user in the user directory, and create, list or revoke its sbom:upload tokens for named direct projects and an SBOM root, in a sysadmin session", "HTTPS")
flow(browser, ingress, "Read or change the managed-feed setting in a sysadmin session", "HTTPS")
flow(api, feed_store, "Publish report, findings, lookup dependencies and ownership keys after checking inventory and deletion generation. Advance the generation atomically on deletion", "SQLite")
flow(feed_store, api, "Require current matches for managed reviews. Read reports independently and historical ownership for assessment routing", "SQLite")
flow(state, api, "Read the managed-feed setting file", "Filesystem")
# ADR 0042: signing in no longer grants access.
flow(browser, ingress, "Grant or remove a user's access, block or unblock a user with a reason, dismiss a waiting sign-in, or read the access record, in a sysadmin session", "HTTPS")
flow(state, api, "Check on every session, access-token and MCP request that the user has a directory entry and no block; the bootstrap sysadmin always passes", "Filesystem")
flow(api, state, "Record each access change and block with the sysadmin and time; end the sessions of users who lost access; grant existing users once at the upgrade", "Filesystem")
# ADR 0042 step 2: groups from the identity provider grant access.
flow(idp, api, "Send the groups claim named by MOSA_OIDC_GROUPS_CLAIM in the identity token or UserInfo at sign-in; at most 1,000 groups per user are kept", "HTTPS")
flow(browser, ingress, "Grant a group from the identity provider the analyst or reviewer role, change it or remove it, in a sysadmin session", "HTTPS")
flow(api, state, "Replace the user's stored groups at each sign-in; store group grants; on removal end the sessions of members nothing else admits; record every change", "Filesystem")
flow(state, api, "Read the stored groups and group grants on every request to compute access and the highest role", "Filesystem")

if __name__ == "__main__":
    if len(sys.argv) > 1:
        model.process()
    else:
        model.check()
        model.resolve()
        writer = csv.writer(sys.stdout, delimiter="\t", lineterminator="\n")
        writer.writerow(("rule", "severity", "target", "description"))
        writer.writerows(sorted((f.threat_id, f.severity, f.target, f.description)
                                for f in model.findings))
