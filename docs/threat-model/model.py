# /// script
# requires-python = ">=3.14,<3.15"
# dependencies = ["pytm==1.3.1"]
# ///
"""Run with uv. Default output is the rule inventory; --dfd emits Graphviz."""
import csv
import sys

from pytm import Actor, Boundary, Dataflow, Datastore, ExternalEntity, Process, Server, TM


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
idp = ExternalEntity("OIDC provider", inBoundary=providers, inScope=False)
dt = ExternalEntity("Dependency-Track", inBoundary=providers, inScope=False)
feeds = ExternalEntity("CISA KEV and Vulnrichment feeds", inBoundary=providers, inScope=False)
epss = ExternalEntity("FIRST EPSS feed", inBoundary=providers, inScope=False)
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
flow(api, dt, "Read findings or export assessments with optional participant email and MCP agent labels using API key", "HTTPS")
flow(dt, api, "Return portfolio and export acknowledgements", "HTTPS")
flow(api, feeds, "Retrieve KEV catalog or CVE enrichment", "HTTPS")
flow(feeds, api, "Return advisory metadata", "HTTPS")
flow(api, epss, "Retrieve daily EPSS bulk feed", "HTTPS")
flow(epss, api, "Return EPSS scores for ranking", "HTTPS")
flow(api, state, "Persist assessments, tokens, evidence or remove eligible retired file", "Filesystem")
flow(operator, api, "Configure Dependency-Track CA trust or permit plaintext on a trusted network", "Container configuration")
flow(api, dt, "Send Dependency-Track API key and assessment data with HTTP opt-in", "HTTP")
flow(dt, api, "Return portfolio and export acknowledgements with HTTP opt-in", "HTTP")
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
