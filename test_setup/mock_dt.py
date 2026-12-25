import base64
import copy
import hashlib
import hmac
import json
import os
import time
import uuid
from collections import deque
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlencode

import jwt
import uvicorn
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import (
    FastAPI,
    File,
    Form,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
)
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

try:
    from .mock_workload import log, workload_from_environment
except ImportError:  # Started as a top-level module, e.g. uvicorn --app-dir test_setup.
    from mock_workload import log, workload_from_environment

app = FastAPI()

# Each profile models the server handlers at the corresponding upstream release tag.
# https://github.com/DependencyTrack/dependency-track/tree/4.14.8/src/main/java/org/dependencytrack/resources/v1
# https://github.com/DependencyTrack/dependency-track/tree/5.2.3/apiserver/src/main/java/org/dependencytrack/resources/v1
DT_REFERENCE_VERSIONS = {"4": "4.14.8", "5": "5.2.3"}
DT_MAJOR = os.getenv("MOSA_MOCK_DT_MAJOR", "4")
if DT_MAJOR not in DT_REFERENCE_VERSIONS:
    raise ValueError("MOSA_MOCK_DT_MAJOR must be 4 or 5")

_completed_tokens: deque[str] = deque(maxlen=1024)


def completed_task():
    token = str(uuid.uuid4())
    _completed_tokens.append(token)
    return {"token": token}


@app.get("/api/version")
def version():
    return {"application": "Dependency-Track", "version": DT_REFERENCE_VERSIONS[DT_MAJOR]}


@app.get("/api/v1/event/token/{token}")
def event_status(token: uuid.UUID):
    if DT_MAJOR == "5" and str(token) in _completed_tokens:
        return {"processing": False, "status": "COMPLETED"}
    return {"processing": False}


@app.post("/api/v1/finding/project/{project_uuid}/analyze")
def analyze_project(request: Request, project_uuid: str):
    get_project(request, project_uuid)
    return completed_task()


oidc_authorization_codes: dict[str, dict[str, str]] = {}
_PKCE_VERIFIER_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~"
)
_OIDC_SIGNING_KEY_ID = "mock-oidc-signing-key"
_OIDC_SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _base64url_uint(value: int) -> str:
    raw = value.to_bytes((value.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


_OIDC_PUBLIC_NUMBERS = _OIDC_SIGNING_KEY.public_key().public_numbers()
_OIDC_PUBLIC_JWK = {
    "kty": "RSA",
    "kid": _OIDC_SIGNING_KEY_ID,
    "use": "sig",
    "alg": "RS256",
    "n": _base64url_uint(_OIDC_PUBLIC_NUMBERS.n),
    "e": _base64url_uint(_OIDC_PUBLIC_NUMBERS.e),
}


def _pkce_code_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _valid_pkce_code_verifier(code_verifier: str) -> bool:
    return 43 <= len(code_verifier) <= 128 and all(
        character in _PKCE_VERIFIER_CHARACTERS for character in code_verifier
    )


# The groups claim of each mock user (ADR 0042 step 2). The local stack
# reads it with MOSA_OIDC_GROUPS_CLAIM=groups; the walkthrough in
# test_setup/README.md grants mosa-newcomers.
MOCK_USER_GROUPS = {
    "analyst": ["mosa-staff"],
    "reviewer": ["mosa-reviewers", "mosa-staff"],
    "sysadmin": ["mosa-admins"],
    "newcomer": ["mosa-newcomers"],
}


def create_mock_oidc_id_token(
    *, username: str, issuer: str, audience: str, nonce: str
) -> str:
    now = int(time.time())
    return jwt.encode(
        {
            "iss": issuer,
            "sub": username,
            "aud": audience,
            "preferred_username": username,
            "email": f"{username}@example.test",
            "name": username.capitalize(),
            "groups": MOCK_USER_GROUPS.get(username, []),
            "nonce": nonce,
            "exp": now + 3600,
            "iat": now,
        },
        _OIDC_SIGNING_KEY,
        algorithm="RS256",
        headers={"kid": _OIDC_SIGNING_KEY_ID},
    )


def check_auth(request: Request):
    api_key = request.headers.get("X-Api-Key")
    auth_header = request.headers.get("Authorization")
    # In a real D-T, any of these would work depending on the endpoint/session
    if not api_key and not auth_header:
        raise HTTPException(
            status_code=401, detail="X-Api-Key or Authorization header required"
        )


# Data Models
class Project(BaseModel):
    name: str
    version: str
    uuid: str
    classifier: str = "APPLICATION"


class Analysis(BaseModel):
    analysisState: str
    isSuppressed: bool = False
    analysisDetails: str | None = None
    analysisJustification: str | None = None
    analysisResponse: str | None = None
    comment: str | None = None
    analysisComments: list | None = None


class AnalysisUpdate(BaseModel):
    project: str
    component: str
    vulnerability: str
    analysisState: str
    isSuppressed: bool = False
    analysisDetails: str | None = None
    analysisJustification: str | None = None
    analysisResponse: str | None = None
    comment: str | None = None


# Mock Data
PROJECT_UUID = "3fa85f64-5717-4562-b3fc-2c963f66afa6"
PROJECT_V2_UUID = "4fa85f64-5717-4562-b3fc-2c963f66afa7"
LIB_UUID = "5fa85f64-5717-4562-b3fc-2c963f66afa8"
LIB_V2_UUID = "6fa85f64-5717-4562-b3fc-2c963f66afa9"

COMPONENT_UUID = "c253b708-3012-4277-8461-893bd5cd61e1"
VULN_UUID_1 = "d9401347-1941-4c12-8700-1c0563821017"  # CVE-2021-44228 (Log4Shell)
VULN_UUID_2 = "e5781a7b-0346-4927-991c-7033580539f5"  # Generic Vuln
VULN_JACKSON_UUID = "f6781a7b-0346-4927-991c-7033580539f6"  # CVE-2019-12384
VULN_NETTY_UUID = "a7781a7b-0346-4927-991c-7033580539f7"  # CVE-2021-21290
VULN_INCOMPLETE_UUID = "b8881a7b-0346-4927-991c-7033580539f8"
VULN_INCONSISTENT_UUID = "c9991a7b-0346-4927-991c-7033580539f9"

JACKSON_UUID = "b253b708-3012-4277-8461-893bd5cd61e2"
NETTY_UUID = "d253b708-3012-4277-8461-893bd5cd61e3"
TEAM_TEST_LIB_UUID = "7fa85f64-5717-4562-b3fc-2c963f66afb0"
VULN_UUID_TEAM = "f6781a7b-0346-4927-991c-7033580539f8"
PROJECT_V1_1_UUID = "8fa85f64-5717-4562-b3fc-2c963f66afb1"
PROJECT_V1_2_UUID = "9fa85f64-5717-4562-b3fc-2c963f66afb2"
PROJECT_V2_1_UUID = "afa85f64-5717-4562-b3fc-2c963f66afb3"
PROJECT_V3_UUID = "bfa85f64-5717-4562-b3fc-2c963f66afb4"
PROJECT_DEEP_GRAPH_UUID = "dfa85f64-5717-4562-b3fc-2c963f66afb6"
# Additional mock vulnerabilities to exercise plaintext assessment formats
VULN_PLAINTEXT_NOT_SET_UUID = "d1111a7b-0346-4927-991c-7033580539f0"
VULN_PLAINTEXT_NOT_AFFECTED_UUID = "d2222a7b-0346-4927-991c-7033580539f1"
VULN_OPEN_PENDING_UUID = "d7777a7b-0346-4927-991c-7033580539fa"
VULN_TEAM_PARTIAL_UUID = "d8888a7b-0346-4927-991c-7033580539fb"
COMMONS_TEXT_UUID = "e253b708-3012-4277-8461-893bd5cd61e4"
VULN_COMMONS_TEXT_UUID = "e1111a7b-0346-4927-991c-7033580539fc"
ASSESSMENT_DEMO_UUIDS = (
    "e103ca71-0381-41b8-8ee3-8d173a706001",
    "e103ca71-0381-41b8-8ee3-8d173a706002",
    "e103ca71-0381-41b8-8ee3-8d173a706003",
    "e103ca71-0381-41b8-8ee3-8d173a706004",
    "e103ca71-0381-41b8-8ee3-8d173a706005",
    "e103ca71-0381-41b8-8ee3-8d173a706006",
)
mock_projects = [
    Project(
        name="Vulnerable Project",
        version="1.0.0",
        uuid=PROJECT_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Vulnerable Project",
        version="2.0.0",
        uuid=PROJECT_V2_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Core Library",
        version="1.0.0",
        uuid=LIB_UUID,
        classifier="LIBRARY",
    ),
    Project(
        name="Core Library",
        version="1.1.0",
        uuid=LIB_V2_UUID,
        classifier="LIBRARY",
    ),
    Project(
        name="Vulnerable Project",
        version="1.1.0",
        uuid=PROJECT_V1_1_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Vulnerable Project",
        version="1.2.0",
        uuid=PROJECT_V1_2_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Vulnerable Project",
        version="1.2.10",
        uuid="cfa85f64-5717-4562-b3fc-2c963f66afb5",
        classifier="APPLICATION",
    ),
    Project(
        name="Vulnerable Project",
        version="2.1.0",
        uuid=PROJECT_V2_1_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Vulnerable Project",
        version="3.0.0",
        uuid=PROJECT_V3_UUID,
        classifier="APPLICATION",
    ),
    Project(
        name="Graph Demo Project",
        version="1.0.0",
        uuid=PROJECT_DEEP_GRAPH_UUID,
        classifier="APPLICATION",
    ),
]

# Analysis key format: project_uuid:component_uuid:vulnerability_uuid
# We will generate mock analysis/findings dynamically for all projects for simplicity
# but keep specific state for the main PROJECT_UUID to pass existing tests.


def load_vulnerability_definitions():
    definitions_path = Path(__file__).resolve().parent / "vuln_definitions.json"
    with open(definitions_path, encoding="utf-8") as f:
        payload = json.load(f)
    return {entry["uuid"]: entry for entry in payload}


def _seed_analysis_path() -> Path:
    return Path(__file__).resolve().parent / "mock_dt_analysis.json"


def _runtime_analysis_path() -> Path:
    if WORKLOAD is not None:
        return WORKLOAD.runtime_analysis_path
    return Path(__file__).resolve().parent / "mock_dt_analysis.runtime.json"


def load_mock_analysis():
    analysis = {}
    for path in (_seed_analysis_path(), _runtime_analysis_path()):
        if path.exists():
            with path.open(encoding="utf-8") as source:
                analysis.update(json.load(source).get("mock_analysis", {}))
    return analysis


def save_mock_analysis():
    runtime_path = _runtime_analysis_path()
    runtime_path.parent.mkdir(parents=True, exist_ok=True)
    with open(runtime_path, "w", encoding="utf-8") as f:
        json.dump({"mock_analysis": mock_analysis}, f, indent=2)


mock_vulnerabilities = load_vulnerability_definitions()
mock_analysis = {}

# An optional synthetic workload (MOSA_MOCK_DT_WORKLOAD). Its projects and
# findings are generated; mock_analysis then holds only the analysis changes
# made since the bundle was loaded.
WORKLOAD = workload_from_environment()
WORKLOAD_PROJECT_UUIDS = WORKLOAD.project_uuids if WORKLOAD is not None else frozenset()
if WORKLOAD is not None:
    mock_projects.extend(Project(**project) for project in WORKLOAD.projects)
    mock_vulnerabilities.update(WORKLOAD.vulnerabilities)
# (source, vulnId) -> definition, first match kept. Lookups by id are common
# during a sync, so they must not scan the whole catalogue.
mock_vulnerabilities_by_id: dict[tuple, dict] = {}
for _vulnerability in mock_vulnerabilities.values():
    mock_vulnerabilities_by_id.setdefault((_vulnerability.get("source"), _vulnerability.get("vulnId")), _vulnerability)


def _analysis_key(project: str, component: str, vulnerability: str) -> str:
    return f"{project}:{component}:{vulnerability}"


def _stored_analysis(key: str):
    if key in mock_analysis:
        return mock_analysis[key]
    return WORKLOAD.analysis_default(key) if WORKLOAD is not None else None


def _analysis_record(key: str) -> dict:
    """Return the editable analysis record for a key, creating it if needed."""
    if key not in mock_analysis:
        base = WORKLOAD.analysis_default(key) if WORKLOAD is not None else None
        mock_analysis[key] = copy.deepcopy(base) if base is not None else {
            "analysisState": "NOT_SET",
            "isSuppressed": False,
            "analysisDetails": "",
            "analysisComments": [],
        }
    return mock_analysis[key]


def _overlay_stored_analysis(finding: dict) -> dict:
    stored = mock_analysis.get(finding["matrix"])
    return finding if stored is None else {**finding, "analysis": stored}


# Responses for the workload are built once and reused until the analysis of
# that project changes. Per project: rows and serialized bodies; "*" holds the
# portfolio, which any change drops.
_workload_cache: dict[str, dict[str, Any]] = {}


def _workload_label(project_uuid: str) -> str:
    if project_uuid == "*":
        return "portfolio"
    project = next((p for p in mock_projects if p.uuid == project_uuid), None)
    return f"{project.name} {project.version}" if project else project_uuid


def _workload_value(project_uuid: str, variant: str, build):
    entries = _workload_cache.setdefault(project_uuid, {})
    if variant in entries:
        log.debug("cache hit: %s %s", _workload_label(project_uuid), variant)
        return entries[variant]
    started = time.perf_counter()
    value = build()
    entries[variant] = value
    if isinstance(value, bytes):
        size = f"{len(value) / 1_000_000:.1f} MB"
    else:
        size = f"{len(value)} rows"
    log.info("built %s for %s: %s in %.2f s",
             variant, _workload_label(project_uuid), size, time.perf_counter() - started)
    return value


def _forget_workload(project_uuid: str) -> None:
    _workload_cache.pop(project_uuid, None)
    _workload_cache.pop("*", None)


def _workload_rows(project_uuid: str, suppressed: bool) -> list:
    return _workload_value(project_uuid, f"rows:{bool(suppressed)}",
                           lambda: list(finding_rows(project_uuid, suppressed)))


def _workload_portfolio_rows(show_suppressed: bool) -> list:
    return _workload_value("*", f"rows:{bool(show_suppressed)}", lambda: [
        row for project in mock_projects
        for row in finding_rows(project.uuid, show_suppressed, portfolio=True)
    ])


def _body_response(project_uuid: str, name: str, build, headers: dict | None = None) -> Response:
    body = _workload_value(
        project_uuid, f"body:{name}",
        lambda: json.dumps(build(), separators=(",", ":")).encode("utf-8"),
    )
    return Response(content=body, media_type="application/json", headers=headers)


def _initialize_default_analysis() -> None:
    mock_analysis.clear()
    mock_analysis.update(load_mock_analysis())

    # Pre-populate other projects with default state
    for p in mock_projects:
        if p.uuid == PROJECT_UUID or p.uuid in WORKLOAD_PROJECT_UUIDS:
            continue
        mock_analysis[_analysis_key(p.uuid, COMPONENT_UUID, VULN_UUID_1)] = {
            "analysisState": "NOT_SET",
            "isSuppressed": False,
        }


_initialize_default_analysis()


@app.get("/api/v1/user/me")
def get_me(request: Request):
    check_auth(request)
    return {"username": "analyst", "email": "analyst@example.com"}


@app.get("/api/v1/project")
def get_projects(request: Request, response: Response, name: str | None = None,
                 pageNumber: int = Query(1, ge=1), pageSize: int = Query(100, ge=1)):
    check_auth(request)
    projects = [p for p in mock_projects if not name or p.name == name]
    response.headers["X-Total-Count"] = str(len(projects))
    start = (pageNumber - 1) * pageSize
    return projects[start:start + pageSize]


# A BOM import and the analysis that followed it, so mosa follows findings.
MOCK_BOM_IMPORTED_MS = 1_767_225_600_000  # 2026-01-01T00:00:00Z


@app.get("/api/v1/project/{project_uuid}")
def get_project(request: Request, project_uuid: str):
    check_auth(request)
    for project in mock_projects:
        if project.uuid == project_uuid:
            return {
                **project.model_dump(),
                "lastBomImport": MOCK_BOM_IMPORTED_MS,
                "lastVulnerabilityAnalysis": MOCK_BOM_IMPORTED_MS + 60_000,
            }
    raise HTTPException(status_code=404, detail="The project could not be found.")


@app.post("/api/v1/bom")
async def upload_bom(
    request: Request,
    bom: UploadFile = File(...),
    project: str | None = Form(None),
    projectName: str | None = Form(None),
    projectVersion: str | None = Form(None),
    autoCreate: bool = Form(False),
):
    check_auth(request)
    await bom.read()

    if project:
        existing = next((p for p in mock_projects if p.uuid == project), None)
        if not existing:
            raise HTTPException(status_code=404, detail="Project not found")
        return completed_task()

    if not projectName:
        raise HTTPException(status_code=400, detail="project or projectName required")

    existing = next(
        (
            p
            for p in mock_projects
            if p.name == projectName and (p.version or "") == (projectVersion or "")
        ),
        None,
    )
    if existing:
        return completed_task()

    if not autoCreate:
        raise HTTPException(status_code=404, detail="Project not found")

    created = Project(
        name=projectName,
        version=projectVersion or "",
        uuid=str(uuid.uuid4()),
        classifier="APPLICATION",
    )
    mock_projects.append(created)
    return completed_task()


def _component_for_vuln(vuln_uuid: str):
    if vuln_uuid in [
        VULN_UUID_1,
        VULN_UUID_2,
        VULN_INCOMPLETE_UUID,
        VULN_INCONSISTENT_UUID,
    ]:
        return {
            "uuid": COMPONENT_UUID,
            "name": "log4j-core",
            "version": "2.14.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
        }
    if vuln_uuid == VULN_JACKSON_UUID:
        return {
            "uuid": JACKSON_UUID,
            "name": "jackson-databind",
            "version": "2.9.8",
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
        }
    if vuln_uuid == VULN_NETTY_UUID:
        return {
            "uuid": NETTY_UUID,
            "name": "netty-common",
            "version": "4.1.42.Final",
            "purl": "pkg:maven/io.netty/netty-common@4.1.42.Final",
        }
    if vuln_uuid == VULN_UUID_TEAM:
        return {
            "uuid": TEAM_TEST_LIB_UUID,
            "name": "team-test-lib",
            "version": "1.0.0",
            "purl": "pkg:maven/org.example/team-test-lib@1.0.0",
        }
    if vuln_uuid == VULN_COMMONS_TEXT_UUID:
        return {
            "uuid": COMMONS_TEXT_UUID,
            "name": "commons-text",
            "version": "1.9",
            "purl": "pkg:maven/org.apache.commons/commons-text@1.9",
        }
    # default fallback component
    return {
        "uuid": COMPONENT_UUID,
        "name": "misc-lib",
        "version": "1.0.0",
        "purl": "pkg:maven/com.example/misc-lib@1.0.0",
    }


def get_findings(project_uuid: str):
    # Check if project exists
    project = next((p for p in mock_projects if p.uuid == project_uuid), None)
    if not project:
        raise HTTPException(404, "The project could not be found.")

    if project_uuid in WORKLOAD_PROJECT_UUIDS:
        return [_overlay_stored_analysis(f) for f in WORKLOAD.findings(project_uuid)]

    # Generate findings for this project
    # We pretend every project uses the same component with the same vulns for simplicity

    current_findings = []

    # Finding 1: Log4Shell
    key1 = f"{project_uuid}:{COMPONENT_UUID}:{VULN_UUID_1}"
    finding1 = {
        "component": {
            "uuid": COMPONENT_UUID,
            "name": "log4j-core",
            "version": "2.14.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
        },
        "vulnerability": mock_vulnerabilities[VULN_UUID_1],
        "analysis": mock_analysis.get(
            key1, {"analysisState": "NOT_SET", "isSuppressed": False}
        ),
        "matrix": key1,
    }
    current_findings.append(finding1)

    # Finding 2: Generic + plaintext state coverage (for major version 1 and 2 builds)
    if project.version.startswith("1.") or project.version.startswith("2."):
        key2 = f"{project_uuid}:{COMPONENT_UUID}:{VULN_UUID_2}"
        finding2 = {
            "component": {
                "uuid": COMPONENT_UUID,
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            },
            "vulnerability": mock_vulnerabilities[VULN_UUID_2],
            "analysis": mock_analysis.get(
                key2, {"analysisState": "NOT_SET", "isSuppressed": False}
            ),
            "matrix": key2,
        }
        current_findings.append(finding2)

        # Add a plaintext NOT_SET assessment vuln for filter coverage
        key_plain_not_set = (
            f"{project_uuid}:{COMPONENT_UUID}:{VULN_PLAINTEXT_NOT_SET_UUID}"
        )
        finding_plain_not_set = {
            "component": {
                "uuid": COMPONENT_UUID,
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            },
            "vulnerability": mock_vulnerabilities[VULN_PLAINTEXT_NOT_SET_UUID],
            "analysis": mock_analysis.get(
                key_plain_not_set, {"analysisState": "NOT_SET", "isSuppressed": False}
            ),
            "matrix": key_plain_not_set,
        }
        current_findings.append(finding_plain_not_set)

        # Add a plaintext NOT_AFFECTED assessment vuln for filter coverage
        key_plain_not_affected = (
            f"{project_uuid}:{COMPONENT_UUID}:{VULN_PLAINTEXT_NOT_AFFECTED_UUID}"
        )
        finding_plain_not_affected = {
            "component": {
                "uuid": COMPONENT_UUID,
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            },
            "vulnerability": mock_vulnerabilities[VULN_PLAINTEXT_NOT_AFFECTED_UUID],
            "analysis": mock_analysis.get(
                key_plain_not_affected,
                {"analysisState": "NOT_AFFECTED", "isSuppressed": False},
            ),
            "matrix": key_plain_not_affected,
        }
        current_findings.append(finding_plain_not_affected)

    # Finding 3: Jackson (on all)
    key3 = f"{project_uuid}:{JACKSON_UUID}:{VULN_JACKSON_UUID}"
    finding3 = {
        "component": {
            "uuid": JACKSON_UUID,
            "name": "jackson-databind",
            "version": "2.9.8",
            "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
        },
        "vulnerability": mock_vulnerabilities[VULN_JACKSON_UUID],
        "analysis": mock_analysis.get(
            key3, {"analysisState": "NOT_SET", "isSuppressed": False}
        ),
        "matrix": key3,
    }
    current_findings.append(finding3)

    # Finding 4: Team Mapping Test (on all projects)
    key4 = f"{project_uuid}:{TEAM_TEST_LIB_UUID}:{VULN_UUID_TEAM}"
    finding4 = {
        "component": {
            "uuid": TEAM_TEST_LIB_UUID,
            "name": "team-test-lib",
            "version": "1.0.0",
            "purl": "pkg:maven/org.example/team-test-lib@1.0.0",
        },
        "vulnerability": mock_vulnerabilities[VULN_UUID_TEAM],
        "analysis": mock_analysis.get(
            key4, {"analysisState": "NOT_SET", "isSuppressed": False}
        ),
        "matrix": key4,
    }
    current_findings.append(finding4)

    # Finding: Transitive dependency (commons-text via internal-lib-a, NOT team-mapped)
    key_ct = f"{project_uuid}:{COMMONS_TEXT_UUID}:{VULN_COMMONS_TEXT_UUID}"
    finding_ct = {
        "component": {
            "uuid": COMMONS_TEXT_UUID,
            "name": "commons-text",
            "version": "1.9",
            "purl": "pkg:maven/org.apache.commons/commons-text@1.9",
        },
        "vulnerability": mock_vulnerabilities[VULN_COMMONS_TEXT_UUID],
        "analysis": mock_analysis.get(
            key_ct, {"analysisState": "NOT_SET", "isSuppressed": False}
        ),
        "matrix": key_ct,
    }
    current_findings.append(finding_ct)

    # Finding 5: Open-filter scenario (pending review with open team assessment)
    key_open = f"{project_uuid}:{COMPONENT_UUID}:{VULN_OPEN_PENDING_UUID}"
    finding_open = {
        "component": {
            "uuid": COMPONENT_UUID,
            "name": "log4j-core",
            "version": "2.14.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
        },
        "vulnerability": mock_vulnerabilities[VULN_OPEN_PENDING_UUID],
        "analysis": mock_analysis.get(
            key_open,
            {
                "analysisState": "IN_TRIAGE",
                "isSuppressed": False,
                "analysisDetails": "--- [Team: team-a] [State: NOT_SET] [Assessed By: internal-test] ---\nPending approval for open workflow.\n\n[Status: Pending Review]",
            },
        ),
        "matrix": key_open,
    }
    current_findings.append(finding_open)

    # Finding 6: Partial team assessment (team-a assessed, team-b still open)
    key_partial = f"{project_uuid}:{COMPONENT_UUID}:{VULN_TEAM_PARTIAL_UUID}"
    finding_partial = {
        "component": {
            "uuid": COMPONENT_UUID,
            "name": "log4j-core",
            "version": "2.14.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
        },
        "vulnerability": mock_vulnerabilities[VULN_TEAM_PARTIAL_UUID],
        "analysis": mock_analysis.get(
            key_partial,
            {
                "analysisState": "IN_TRIAGE",
                "isSuppressed": False,
                "analysisDetails": "--- [Team: team-a] [State: NOT_AFFECTED] [Assessed By: reviewer] ---\n--- [Team: team-b] [State: NOT_SET] [Assessed By: reviewer] ---\nTeam-b assessment still required.\n\n[Status: Pending Review]",
            },
        ),
        "matrix": key_partial,
    }
    current_findings.append(finding_partial)

    # Finding 5: Netty (only on Vulnerable Project)
    if "Vulnerable Project" in project.name:
        key5 = f"{project_uuid}:{NETTY_UUID}:{VULN_NETTY_UUID}"
        finding5 = {
            "component": {
                "uuid": NETTY_UUID,
                "name": "netty-common",
                "version": "4.1.42.Final",
                "purl": "pkg:maven/io.netty/netty-common@4.1.42.Final",
            },
            "vulnerability": mock_vulnerabilities[VULN_NETTY_UUID],
            "analysis": mock_analysis.get(
                key5,
                {
                    "analysisState": "NOT_SET",
                    "isSuppressed": False,
                    # Plain-text details for NOT_SET state
                    "analysisDetails": "Default not set assessment; no structured blocks present.",
                },
            ),
            "matrix": key5,
        }
        current_findings.append(finding5)

        # Finding 6: INCOMPLETE logic triggers when some are matching and others missing
        key_inc = f"{project_uuid}:{COMPONENT_UUID}:{VULN_INCOMPLETE_UUID}"
        finding_inc = {
            "component": {
                "uuid": COMPONENT_UUID,
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            },
            "vulnerability": mock_vulnerabilities[VULN_INCOMPLETE_UUID],
            "analysis": mock_analysis.get(
                key_inc, {"analysisState": "NOT_SET", "isSuppressed": False}
            ),
            "matrix": key_inc,
        }
        current_findings.append(finding_inc)

        # Second instance for INCOMPLETE state (Jackson doesn't have assessment for this vuln)
        key_inc_2 = f"{project_uuid}:{JACKSON_UUID}:{VULN_INCOMPLETE_UUID}"
        finding_inc_2 = {
            "component": {
                "uuid": JACKSON_UUID,
                "name": "jackson-databind",
                "version": "2.9.8",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
            },
            "vulnerability": mock_vulnerabilities[VULN_INCOMPLETE_UUID],
            "analysis": {"analysisState": "NOT_SET", "isSuppressed": False},
            "matrix": key_inc_2,
        }
        current_findings.append(finding_inc_2)

        # Finding 7: INCONSISTENT logic triggers when there are matching conflicting states
        key_incon = f"{project_uuid}:{COMPONENT_UUID}:{VULN_INCONSISTENT_UUID}"
        finding_incon = {
            "component": {
                "uuid": COMPONENT_UUID,
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            },
            "vulnerability": mock_vulnerabilities[VULN_INCONSISTENT_UUID],
            "analysis": mock_analysis.get(
                key_incon, {"analysisState": "NOT_SET", "isSuppressed": False}
            ),
            "matrix": key_incon,
        }
        current_findings.append(finding_incon)

        # Second instance for INCONSISTENT state (EXPLOITABLE vs FALSE_POSITIVE)
        key_incon_2 = f"{project_uuid}:{JACKSON_UUID}:{VULN_INCONSISTENT_UUID}"
        finding_incon_2 = {
            "component": {
                "uuid": JACKSON_UUID,
                "name": "jackson-databind",
                "version": "2.9.8",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
            },
            "vulnerability": mock_vulnerabilities[VULN_INCONSISTENT_UUID],
            "analysis": {"analysisState": "EXPLOITABLE", "isSuppressed": False},
            "matrix": key_incon_2,
        }
        current_findings.append(finding_incon_2)

    # Add additional vulnerabilities to simulate realistic count
    existing_vuln_uuids = {fv["vulnerability"]["uuid"] for fv in current_findings}

    def add_vuln(vuln_uuid, component_override=None, analysis_override=None):
        if vuln_uuid in existing_vuln_uuids:
            return
        component = component_override or _component_for_vuln(vuln_uuid)
        key = f"{project_uuid}:{component['uuid']}:{vuln_uuid}"
        current_findings.append(
            {
                "component": component,
                "vulnerability": mock_vulnerabilities[vuln_uuid],
                "analysis": mock_analysis.get(
                    key,
                    analysis_override
                    or {"analysisState": "NOT_SET", "isSuppressed": False},
                ),
                "matrix": key,
            }
        )

    # Baseline realistic coverage per project type
    if project.name == "Vulnerable Project":
        if project_uuid == PROJECT_UUID:
            for vuln_uuid in ASSESSMENT_DEMO_UUIDS:
                add_vuln(vuln_uuid, component_override=_component_for_vuln(VULN_UUID_1))
        base_set = [VULN_UUID_1, VULN_JACKSON_UUID, VULN_UUID_2]
        extra_by_version = {
            "1.0.0": [VULN_NETTY_UUID, VULN_PLAINTEXT_NOT_SET_UUID],
            "1.1.0": [
                VULN_NETTY_UUID,
                VULN_PLAINTEXT_NOT_SET_UUID,
                VULN_PLAINTEXT_NOT_AFFECTED_UUID,
            ],
            "1.2.0": [
                VULN_NETTY_UUID,
                VULN_INCOMPLETE_UUID,
                VULN_PLAINTEXT_NOT_SET_UUID,
                VULN_PLAINTEXT_NOT_AFFECTED_UUID,
            ],
            "1.2.10": [
                VULN_NETTY_UUID,
                VULN_INCOMPLETE_UUID,
                VULN_INCONSISTENT_UUID,
                "d3331a7b-0346-4927-991c-7033580539f2",
            ],
            "2.0.0": [
                VULN_NETTY_UUID,
                VULN_INCONSISTENT_UUID,
                "d3331a7b-0346-4927-991c-7033580539f2",
                "d4441a7b-0346-4927-991c-7033580539f3",
            ],
            "2.1.0": [
                VULN_NETTY_UUID,
                VULN_INCONSISTENT_UUID,
                "d3331a7b-0346-4927-991c-7033580539f2",
                "d4441a7b-0346-4927-991c-7033580539f3",
                "d5551a7b-0346-4927-991c-7033580539f4",
            ],
            "3.0.0": [
                VULN_NETTY_UUID,
                VULN_INCONSISTENT_UUID,
                "d3331a7b-0346-4927-991c-7033580539f2",
                "d4441a7b-0346-4927-991c-7033580539f3",
                "d5551a7b-0346-4927-991c-7033580539f4",
                VULN_INCOMPLETE_UUID,
            ],
        }

        add_vuln_list = base_set + extra_by_version.get(project.version, [])
        for vuln_uuid in add_vuln_list:
            add_vuln(vuln_uuid)

        # some projects add a second component to simulate dependency chain
        component = {
            "uuid": "accd5b70-8888-4277-8461-893bd5cd6200",
            "name": "utility-lib",
            "version": "3.1.2",
            "purl": "pkg:maven/org.example/utility-lib@3.1.2",
        }
        add_vuln("d3331a7b-0346-4927-991c-7033580539f2", component_override=component)

    elif project.name == "Core Library":
        for vuln_uuid in [
            VULN_JACKSON_UUID,
            VULN_NETTY_UUID,
            VULN_UUID_2,
            VULN_PLAINTEXT_NOT_SET_UUID,
            "d4441a7b-0346-4927-991c-7033580539f3",
        ]:
            add_vuln(vuln_uuid)

    else:
        # Economical sample data for other project versions
        for vuln_uuid in [VULN_UUID_1, VULN_JACKSON_UUID, VULN_UUID_2]:
            add_vuln(vuln_uuid)

    # Findings keep Dependency-Track's real shape: no top-level uuid, only
    # "matrix" (mosa derives its finding key from it; mosa/finding_keys.py).
    now_ms = int(time.time() * 1000)
    day_ms = 24 * 60 * 60 * 1000
    for index, finding in enumerate(current_findings):
        days_old = 7 if index % 4 == 0 else 35
        finding.setdefault(
            "attribution",
            {"attributedOn": now_ms - days_old * day_ms},
        )

    return current_findings


def finding_rows(project_uuid: str, include_suppressed: bool, *, portfolio=False):
    for finding in get_findings(project_uuid):
        stored = finding.get("analysis") or {}
        suppressed = stored.get("isSuppressed", False)
        if suppressed and not include_suppressed:
            continue
        analysis = {"state": stored.get("analysisState", "NOT_SET"), "isSuppressed": suppressed}
        if portfolio or DT_MAJOR == "5":
            # Dependency-Track 5.x packages the details of every finding, as an
            # empty string when there are none (mosa reads the export's
            # analysis as complete; see DTClient.get_vulnerabilities).
            analysis["detail"] = stored.get("analysisDetails") or ""
        yield {**finding, "component": {**finding["component"], "project": project_uuid}, "analysis": analysis}


def findings_page(response, rows, page_number, page_size):
    response.headers["X-Total-Count"] = str(len(rows))
    if DT_MAJOR == "5":
        response.headers["X-Total-Count-Type"] = "EXACT"
    start = (page_number - 1) * page_size
    return rows[start:start + page_size]


@app.get("/api/v1/finding/project/{project_uuid}")
def project_findings(project_uuid: str, response: Response, suppressed: bool = False,
                     pageNumber: int = Query(1, ge=1), pageSize: int = Query(100, ge=1)):
    if project_uuid in WORKLOAD_PROJECT_UUIDS:
        rows = _workload_rows(project_uuid, suppressed)
        if DT_MAJOR == "4":
            return _body_response(project_uuid, f"findings:{bool(suppressed)}", lambda: rows,
                                  headers={"X-Total-Count": str(len(rows))})
        return findings_page(response, rows, pageNumber, pageSize)
    rows = list(finding_rows(project_uuid, suppressed))
    if DT_MAJOR == "4":
        response.headers["X-Total-Count"] = str(len(rows))
        return rows
    return findings_page(response, rows, pageNumber, pageSize)


@app.get("/api/v1/finding")
def portfolio_findings(response: Response, showSuppressed: bool = False,
                       pageNumber: int = Query(1, ge=1), pageSize: int = Query(100, ge=1)):
    if WORKLOAD is not None:
        rows = _workload_portfolio_rows(showSuppressed)
    else:
        rows = [row for project in mock_projects
                for row in finding_rows(project.uuid, showSuppressed, portfolio=True)]
    return findings_page(response, rows, pageNumber, pageSize)


@app.get("/api/v1/vulnerability/source/{source}/vuln/{vuln_id}")
def vulnerability_by_id(source: str, vuln_id: str):
    vulnerability = mock_vulnerabilities_by_id.get((source, vuln_id))
    if vulnerability is None:
        raise HTTPException(404, "The vulnerability could not be found.")
    return vulnerability


@app.get("/api/v1/finding/project/{project_uuid}/export")
def export_findings(project_uuid: str):
    if project_uuid in WORKLOAD_PROJECT_UUIDS:
        # Cached with the timestamp of its first build.
        return _body_response(project_uuid, "export", lambda: _export_payload(project_uuid))
    return _export_payload(project_uuid)


def _export_payload(project_uuid: str) -> dict:
    return {
        "version": "1.4" if DT_MAJOR == "4" else "1.5",
        "meta": {**version(), "timestamp": datetime.now(UTC).isoformat()},
        "project": next(
            (
                project.model_dump()
                for project in mock_projects
                if project.uuid == project_uuid
            ),
            {"uuid": project_uuid},
        ),
        "findings": list(finding_rows(project_uuid, False)),
    }


@app.get("/api/v1/vulnerability/project/{project_uuid}")
def get_vulns(project_uuid: str):
    if project_uuid in WORKLOAD_PROJECT_UUIDS:
        return _body_response(project_uuid, "vulns", lambda: _vulnerabilities(project_uuid))
    return _vulnerabilities(project_uuid)


def _vulnerabilities(project_uuid: str) -> list:
    # Return vulnerabilities present in the project
    findings = get_findings(project_uuid)
    # Extract unique vulns
    vulns = {}
    for f in findings:
        v = f["vulnerability"]
        vulns[v["uuid"]] = v
    return list(vulns.values())


@app.get("/api/v1/bom/cyclonedx/project/{project_uuid}")
def get_bom(project_uuid: str):
    project = next((p for p in mock_projects if p.uuid == project_uuid), None)

    if project_uuid in WORKLOAD_PROJECT_UUIDS:
        return _body_response(project_uuid, "bom", lambda: WORKLOAD.bom(project_uuid))

    if project_uuid == PROJECT_DEEP_GRAPH_UUID:
        # Deep branching demo for the frontend dependency graph:
        # root fans in to team-a-comp from the left and right, then team-a-comp
        # fans out again before converging back on log4j-core.
        team_a_uuid = "44444444-4444-4444-4444-444444444444"
        left_pre_a_uuid = "11111111-aaaa-aaaa-aaaa-111111111111"
        left_pre_b_uuid = "11111111-bbbb-bbbb-bbbb-111111111111"
        right_pre_a_uuid = "22222222-aaaa-aaaa-aaaa-222222222222"
        right_pre_b_uuid = "22222222-bbbb-bbbb-bbbb-222222222222"
        left_post_a_uuid = "33333333-aaaa-aaaa-aaaa-333333333333"
        left_post_b_uuid = "33333333-bbbb-bbbb-bbbb-333333333333"
        right_post_a_uuid = "66666666-aaaa-aaaa-aaaa-666666666666"
        right_post_b_uuid = "66666666-bbbb-bbbb-bbbb-666666666666"

        metadata_component = {
            "bom-ref": project_uuid,
            "name": project.name if project else "Unknown",
            "version": project.version if project else "0.0.0",
            "type": "application",
            "uuid": project_uuid,
        }

        components = [
            {
                "type": "library",
                "name": "left-entry-lib",
                "version": "1.0.0",
                "bom-ref": left_pre_a_uuid,
                "uuid": left_pre_a_uuid,
            },
            {
                "type": "library",
                "name": "left-funnel-lib",
                "version": "1.1.0",
                "bom-ref": left_pre_b_uuid,
                "uuid": left_pre_b_uuid,
            },
            {
                "type": "library",
                "name": "right-entry-lib",
                "version": "2.0.0",
                "bom-ref": right_pre_a_uuid,
                "uuid": right_pre_a_uuid,
            },
            {
                "type": "library",
                "name": "right-funnel-lib",
                "version": "2.1.0",
                "bom-ref": right_pre_b_uuid,
                "uuid": right_pre_b_uuid,
            },
            {
                "type": "library",
                "name": "team-a-comp",
                "version": "1.0.0",
                "bom-ref": team_a_uuid,
                "uuid": team_a_uuid,
            },
            {
                "type": "library",
                "name": "left-runtime-lib",
                "version": "3.0.0",
                "bom-ref": left_post_a_uuid,
                "uuid": left_post_a_uuid,
            },
            {
                "type": "library",
                "name": "left-runtime-deep-lib",
                "version": "3.1.0",
                "bom-ref": left_post_b_uuid,
                "uuid": left_post_b_uuid,
            },
            {
                "type": "library",
                "name": "right-runtime-lib",
                "version": "4.0.0",
                "bom-ref": right_post_a_uuid,
                "uuid": right_post_a_uuid,
            },
            {
                "type": "library",
                "name": "right-runtime-deep-lib",
                "version": "4.1.0",
                "bom-ref": right_post_b_uuid,
                "uuid": right_post_b_uuid,
            },
            {
                "type": "library",
                "name": "log4j-core",
                "version": "2.14.0",
                "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
                "bom-ref": COMPONENT_UUID,
                "uuid": COMPONENT_UUID,
            },
            {
                "type": "library",
                "name": "jackson-databind",
                "version": "2.9.8",
                "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
                "bom-ref": JACKSON_UUID,
                "uuid": JACKSON_UUID,
            },
        ]

        dependencies = [
            {"ref": project_uuid, "dependsOn": [left_pre_a_uuid, right_pre_a_uuid, JACKSON_UUID]},
            {"ref": left_pre_a_uuid, "dependsOn": [left_pre_b_uuid]},
            {"ref": left_pre_b_uuid, "dependsOn": [team_a_uuid]},
            {"ref": right_pre_a_uuid, "dependsOn": [right_pre_b_uuid]},
            {"ref": right_pre_b_uuid, "dependsOn": [team_a_uuid]},
            {"ref": team_a_uuid, "dependsOn": [left_post_a_uuid, right_post_a_uuid]},
            {"ref": left_post_a_uuid, "dependsOn": [left_post_b_uuid]},
            {"ref": left_post_b_uuid, "dependsOn": [COMPONENT_UUID]},
            {"ref": right_post_a_uuid, "dependsOn": [right_post_b_uuid]},
            {"ref": right_post_b_uuid, "dependsOn": [COMPONENT_UUID]},
            {"ref": COMPONENT_UUID, "dependsOn": []},
            {"ref": JACKSON_UUID, "dependsOn": []},
        ]

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {"component": metadata_component},
            "components": components,
            "dependencies": dependencies,
        }

    if project_uuid == PROJECT_V2_UUID:
        # Root -> TeamBComp -> TeamAComp -> log4j-core
        # Vulnerable component should inherit only TeamA, not the higher-level TeamB.
        team_a_uuid = "44444444-4444-4444-4444-444444444444"
        team_b_uuid = "55555555-5555-5555-5555-555555555555"

        metadata_component = {
            "bom-ref": project_uuid,
            "name": project.name if project else "Unknown",
            "version": project.version if project else "0.0.0",
            "type": "application",
            "uuid": project_uuid,
        }

        comp_team_b = {
            "type": "library",
            "name": "team-b-comp",
            "version": "1.0.0",
            "bom-ref": team_b_uuid,
            "uuid": team_b_uuid,
        }

        comp_team_a = {
            "type": "library",
            "name": "team-a-comp",
            "version": "1.0.0",
            "bom-ref": team_a_uuid,
            "uuid": team_a_uuid,
        }

        comp_log4j = {
            "type": "library",
            "name": "log4j-core",
            "version": "2.14.0",
            "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
            "bom-ref": COMPONENT_UUID,
            "uuid": COMPONENT_UUID,
        }

        components = [comp_team_b, comp_team_a, comp_log4j]
        dependencies = [
            {"ref": project_uuid, "dependsOn": [team_b_uuid]},
            {"ref": team_b_uuid, "dependsOn": [team_a_uuid]},
            {"ref": team_a_uuid, "dependsOn": [COMPONENT_UUID]},
            {"ref": COMPONENT_UUID, "dependsOn": []},
        ]

        return {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {"component": metadata_component},
            "components": components,
            "dependencies": dependencies,
        }

    # Define intermediate components for trace
    # App -> Intermediate Lib A -> Intermediate Lib B -> log4j-core
    # We will only add this structure for the main "Vulnerable Project" (PROJECT_UUID)
    # properly.

    components = []
    dependencies = []

    # root component (The Project itself)
    metadata_component = {
        "bom-ref": project_uuid,  # Usually the project UUID is the root ref
        "name": project.name if project else "Unknown",
        "version": project.version if project else "0.0.0",
        "type": "application",
        "uuid": project_uuid,
    }

    # Internal libraries
    lib_a_uuid = "11111111-1111-1111-1111-111111111111"
    lib_b_uuid = "22222222-2222-2222-2222-222222222222"
    lib_c_uuid = "33333333-3333-3333-3333-333333333333"

    comp_lib_a = {
        "type": "library",
        "name": "internal-lib-a",
        "version": "1.0.0",
        "bom-ref": lib_a_uuid,
        "uuid": lib_a_uuid,
    }

    comp_lib_b = {
        "type": "library",
        "name": "internal-lib-b",
        "version": "1.2.3",
        "bom-ref": lib_b_uuid,
        "uuid": lib_b_uuid,
    }

    comp_lib_c = {
        "type": "library",
        "name": "internal-lib-c",
        "version": "2.0.0",
        "bom-ref": lib_c_uuid,
        "uuid": lib_c_uuid,
    }

    # The Vulnerable Component (log4j-core)
    # defined globally as COMPONENT_UUID
    comp_log4j = {
        "type": "library",
        "name": "log4j-core",
        "version": "2.14.0",
        "purl": "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.0",
        "bom-ref": COMPONENT_UUID,
        "uuid": COMPONENT_UUID,
    }

    comp_jackson = {
        "type": "library",
        "name": "jackson-databind",
        "version": "2.9.8",
        "purl": "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.8",
        "bom-ref": JACKSON_UUID,
        "uuid": JACKSON_UUID,
    }

    comp_netty = {
        "type": "library",
        "name": "netty-common",
        "version": "4.1.42.Final",
        "purl": "pkg:maven/io.netty/netty-common@4.1.42.Final",
        "bom-ref": NETTY_UUID,
        "uuid": NETTY_UUID,
    }

    comp_team_test = {
        "type": "library",
        "name": "team-test-lib",
        "version": "1.0.0",
        "purl": "pkg:maven/org.example/team-test-lib@1.0.0",
        "bom-ref": TEAM_TEST_LIB_UUID,
        "uuid": TEAM_TEST_LIB_UUID,
    }

    comp_commons_text = {
        "type": "library",
        "name": "commons-text",
        "version": "1.9",
        "purl": "pkg:maven/org.apache.commons/commons-text@1.9",
        "bom-ref": COMMONS_TEXT_UUID,
        "uuid": COMMONS_TEXT_UUID,
    }

    components = [
        comp_lib_a,
        comp_lib_b,
        comp_lib_c,
        comp_log4j,
        comp_jackson,
        comp_netty,
        comp_team_test,
        comp_commons_text,
    ]

    # Dependencies (The Chain)
    # Root -> Lib A, Lib C, Jackson, Netty, Team Test Lib
    dep_root = {
        "ref": project_uuid,
        "dependsOn": [
            lib_a_uuid,
            lib_c_uuid,
            JACKSON_UUID,
            NETTY_UUID,
            TEAM_TEST_LIB_UUID,
        ],
    }
    # Lib A -> Lib B, Commons Text
    dep_a = {
        "ref": lib_a_uuid,
        "dependsOn": [lib_b_uuid, COMMONS_TEXT_UUID],
    }
    # Lib B -> log4j
    dep_b = {
        "ref": lib_b_uuid,
        "dependsOn": [COMPONENT_UUID],
    }
    # Lib C -> log4j
    dep_c = {
        "ref": lib_c_uuid,
        "dependsOn": [COMPONENT_UUID],
    }
    # log4j -> []
    dep_log4j = {
        "ref": COMPONENT_UUID,
        "dependsOn": [],
    }
    # Jackson -> []
    dep_jackson = {
        "ref": JACKSON_UUID,
        "dependsOn": [],
    }
    # Netty -> []
    dep_netty = {
        "ref": NETTY_UUID,
        "dependsOn": [],
    }
    # Team Test Lib -> []
    dep_team_test = {
        "ref": TEAM_TEST_LIB_UUID,
        "dependsOn": [],
    }
    # Commons Text -> [] (transitive via lib_a which is NOT team-mapped)
    dep_commons_text = {
        "ref": COMMONS_TEXT_UUID,
        "dependsOn": [],
    }

    dependencies = [
        dep_root,
        dep_a,
        dep_b,
        dep_c,
        dep_log4j,
        dep_jackson,
        dep_netty,
        dep_team_test,
        dep_commons_text,
    ]

    # Minimal valid CycloneDX BOM
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "version": 1,
        "metadata": {"component": metadata_component},
        "components": components,
        "dependencies": dependencies,
    }


@app.get("/api/v1/analysis")
def get_analysis(project: str, component: str, vulnerability: str):
    key = f"{project}:{component}:{vulnerability}"
    stored = _stored_analysis(key)
    if stored is None:
        raise HTTPException(404, "No analysis exists.")
    return stored


@app.put("/api/v1/analysis")
def update_analysis(update: AnalysisUpdate):
    key = f"{update.project}:{update.component}:{update.vulnerability}"
    record = _analysis_record(key)
    _forget_workload(update.project)

    record["analysisState"] = update.analysisState
    record["isSuppressed"] = update.isSuppressed
    if update.analysisDetails is not None:
        record["analysisDetails"] = update.analysisDetails
    if update.analysisJustification:
        record["analysisJustification"] = update.analysisJustification
    if update.analysisResponse:
        record["analysisResponse"] = update.analysisResponse
    if update.comment:
        # In D-T, comments are usually a list.
        if "analysisComments" not in record:
            record["analysisComments"] = []

        # Add to the comments list (which is what mosa reads)
        record["analysisComments"].append(
            {"comment": update.comment, "timestamp": int(time.time() * 1000)}
        )

        # Also append to details for backward compatibility in the text view if needed
        if "analysisDetails" not in record:
            record["analysisDetails"] = ""
        record["analysisDetails"] += f"\n\n[Comment] {update.comment}"

    save_mock_analysis()
    return record


class MockAnalysisOverride(BaseModel):
    project: str
    component: str
    vulnerability: str
    analysisState: str | None = None
    isSuppressed: bool | None = None
    analysisDetails: str | None = None
    analysisJustification: str | None = None
    analysisComments: list | None = None


@app.get("/api/v1/mock/analysis")
def get_mock_analysis(project: str, component: str, vulnerability: str):
    key = _analysis_key(project, component, vulnerability)
    stored = _stored_analysis(key)
    if stored is None:
        raise HTTPException(status_code=404, detail="Mock analysis entry not found")
    return stored


@app.post("/api/v1/mock/analysis")
def set_mock_analysis(override: MockAnalysisOverride):
    key = _analysis_key(override.project, override.component, override.vulnerability)
    record = _analysis_record(key)
    _forget_workload(override.project)

    if override.analysisState is not None:
        record["analysisState"] = override.analysisState
    if override.isSuppressed is not None:
        record["isSuppressed"] = override.isSuppressed
    if override.analysisDetails is not None:
        record["analysisDetails"] = override.analysisDetails
    if override.analysisJustification is not None:
        record["analysisJustification"] = override.analysisJustification
    if override.analysisComments is not None:
        record["analysisComments"] = override.analysisComments

    save_mock_analysis()
    return record


@app.post("/api/v1/mock/analysis/reset")
def reset_mock_analysis():
    runtime_path = _runtime_analysis_path()
    if runtime_path.exists():
        runtime_path.unlink()
    _workload_cache.clear()
    _initialize_default_analysis()
    save_mock_analysis()
    return {"status": "reset"}


@app.get("/.well-known/openid-configuration")
def openid_configuration(request: Request):
    base_url = str(request.base_url).rstrip("/")
    return {
        "issuer": base_url,
        "authorization_endpoint": f"{base_url}/auth/authorize",
        "token_endpoint": f"{base_url}/auth/token",
        "userinfo_endpoint": f"{base_url}/auth/userinfo",
        "jwks_uri": f"{base_url}/auth/jwks",
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["RS256"],
        "scopes_supported": ["openid", "profile", "email"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_post",
            "client_secret_basic",
            "none",
        ],
        "code_challenge_methods_supported": ["S256"],
        "claims_supported": ["sub", "preferred_username", "email", "name", "groups"],
    }


@app.get("/auth/authorize", response_class=HTMLResponse)
def authorize(
    client_id: str,
    redirect_uri: str,
    state: str | None = None,
    scope: str = "openid",
    response_type: str = "code",
    code_challenge: str = "",
    code_challenge_method: str = "",
    nonce: str = "",
):
    if not code_challenge or code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="S256 PKCE is required")

    return f"""
    <html>
        <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <meta name="color-scheme" content="dark light">
            <title>mosa · Local sign-in</title>
            <style>
                :root {{
                    color-scheme: dark;
                    --canvas: #26282c;
                    --surface: #303237;
                    --raised: #3b3c3f;
                    --text: #f1eee5;
                    --muted: #c6c3bc;
                    --quiet: #96958f;
                    --border: #4a4c4e;
                    --accent: #a6b9bb;
                    --accent-hover: #c2d0d1;
                    --accent-surface: #34464c;
                }}
                @media (prefers-color-scheme: light) {{
                    :root {{
                        color-scheme: light;
                        --canvas: #f1efea;
                        --surface: #fbf9f5;
                        --raised: #e6e3dc;
                        --text: #3f4144;
                        --muted: #6b6b67;
                        --quiet: #85847f;
                        --border: #cfccc4;
                        --accent: #5c737a;
                        --accent-hover: #45595f;
                        --accent-surface: #e3e8e7;
                    }}
                }}
                * {{ box-sizing: border-box; }}
                body {{
                    min-height: 100vh;
                    margin: 0;
                    padding: 24px;
                    display: grid;
                    place-items: center;
                    background: var(--canvas);
                    color: var(--text);
                    font-family: Manrope, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                }}
                .card {{
                    width: min(100%, 420px);
                    padding: 32px;
                    border: 1px solid var(--border);
                    border-radius: 18px;
                    background: var(--surface);
                    box-shadow: 0 20px 55px rgb(0 0 0 / .18);
                }}
                .eyebrow {{
                    margin: 0 0 10px;
                    color: var(--accent);
                    font-size: 11px;
                    font-weight: 700;
                    letter-spacing: .16em;
                    text-align: center;
                    text-transform: uppercase;
                }}
                h1 {{ margin: 0; font-size: 25px; line-height: 1.25; text-align: center; }}
                .intro {{ margin: 12px 0 26px; color: var(--muted); font-size: 14px; line-height: 1.55; text-align: center; }}
                .roles {{ display: grid; gap: 12px; }}
                .role {{
                    width: 100%;
                    padding: 13px 15px;
                    border: 1px solid var(--border);
                    border-radius: 10px;
                    background: var(--raised);
                    color: var(--text);
                    cursor: pointer;
                    font: inherit;
                    text-align: left;
                    transition: border-color .15s ease, background .15s ease, transform .15s ease;
                }}
                .role:hover {{ border-color: var(--accent); background: var(--accent-surface); }}
                .role:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 3px; }}
                .role:active {{ transform: translateY(1px); }}
                .role-title {{ display: block; font-size: 14px; font-weight: 700; }}
                .role-detail {{ display: block; margin-top: 3px; color: var(--muted); font-size: 12px; }}
                .footer {{ margin: 24px 0 0; padding-top: 17px; border-top: 1px solid var(--border); color: var(--quiet); font-size: 11px; text-align: center; }}
                @media (max-width: 480px) {{ .card {{ padding: 26px 22px; }} }}
            </style>
        </head>
        <body>
            <main class="card">
                <p class="eyebrow">mosa · local development</p>
                <h1>Sign in to mosa</h1>
                <p class="intro">Choose a role to continue through the local mock identity provider.</p>
                <div class="roles">
                    <form action="/auth/authorize" method="POST">
                        <input type="hidden" name="redirect_uri" value="{redirect_uri}">
                        <input type="hidden" name="state" value="{state or ""}">
                        <input type="hidden" name="client_id" value="{client_id}">
                        <input type="hidden" name="nonce" value="{nonce}">
                        <input type="hidden" name="code_challenge" value="{code_challenge}">
                        <input type="hidden" name="code_challenge_method" value="{code_challenge_method}">
                        <div class="roles">
                            <button type="submit" class="role" name="username" value="analyst">
                                <span class="role-title">Continue as analyst</span>
                                <span class="role-detail">Use the analyst view</span>
                            </button>
                            <button type="submit" class="role" name="username" value="reviewer">
                                <span class="role-title">Continue as reviewer</span>
                                <span class="role-detail">Review assessments</span>
                            </button>
                            <button type="submit" class="role" name="username" value="sysadmin">
                                <span class="role-title">Continue as system administrator</span>
                                <span class="role-detail">Manage users and workspace settings</span>
                            </button>
                            <button type="submit" class="role" name="username" value="newcomer">
                                <span class="role-title">Continue as a new user</span>
                                <span class="role-detail">Not granted yet: waits for a system administrator</span>
                            </button>
                        </div>
                    </form>
                </div>
                <p class="footer">Local mock sign-in · no real identity provider</p>
            </main>
        </body>
    </html>
    """


@app.post("/auth/authorize")
def authorize_post(
    username: str = Form(...),
    redirect_uri: str = Form(...),
    client_id: str = Form(...),
    state: str = Form(""),
    nonce: str = Form(""),
    code_challenge: str = Form(...),
    code_challenge_method: str = Form(...),
):
    if not code_challenge or code_challenge_method != "S256":
        raise HTTPException(status_code=400, detail="S256 PKCE is required")

    # Simulated auth code
    code = f"mock_code_{username}_{uuid.uuid4().hex}"
    oidc_authorization_codes[code] = {
        "code_challenge": code_challenge,
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "username": username,
        "nonce": nonce,
    }
    sep = "&" if "?" in redirect_uri else "?"
    callback_params = {"code": code}
    if state:
        callback_params["state"] = state
    url = f"{redirect_uri}{sep}{urlencode(callback_params)}"
    return RedirectResponse(url=url, status_code=303)


@app.get("/auth/jwks")
def oidc_jwks():
    return {"keys": [_OIDC_PUBLIC_JWK]}


@app.post("/auth/token")
def token(
    request: Request,
    code: str = Form(...),
    grant_type: str = Form(...),
    redirect_uri: str = Form(...),
    client_id: str | None = Form(None),
    client_secret: str | None = Form(None),
    code_verifier: str = Form(...),
):
    authorization_code = oidc_authorization_codes.pop(code, None)
    if (
        authorization_code is None
        or grant_type != "authorization_code"
        or authorization_code["client_id"] != client_id
        or authorization_code["redirect_uri"] != redirect_uri
        or not _valid_pkce_code_verifier(code_verifier)
        or not hmac.compare_digest(
            authorization_code["code_challenge"],
            _pkce_code_challenge(code_verifier),
        )
    ):
        raise HTTPException(status_code=400, detail="Invalid PKCE code verifier")

    id_token = create_mock_oidc_id_token(
        username=authorization_code["username"],
        issuer=str(request.base_url).rstrip("/"),
        audience=authorization_code["client_id"],
        nonce=authorization_code["nonce"],
    )

    return {
        "access_token": "mock_access_token",
        "id_token": id_token,
        "token_type": "Bearer",
        "expires_in": 3600,
    }


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8081)
