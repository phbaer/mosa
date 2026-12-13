"""Run mosa, mock Dependency-Track and HTTP clients inside one offline container."""

import argparse
import asyncio
import json
import os
import secrets
import shutil
import subprocess
import sys
import sysconfig
from collections import defaultdict
from contextlib import AsyncExitStack, contextmanager
from datetime import UTC, datetime
from pathlib import Path
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
APP = "http://127.0.0.1:8000"
SOURCE = "http://127.0.0.1:8081"
PAGE = "/api/tasks/benchmark/groups"


def launch(args):
    # Mount only source, runtime and public fixtures. The mock writes its
    # mutable state to a fresh copy inside the container.
    if not (Path(sys.base_prefix) / "bin/python").is_file() or sys.base_prefix in ("/", "/usr", "/usr/local"):
        raise SystemExit("Use a uv-managed standalone Linux Python installation")
    mounts = {
        Path(sys.base_prefix): "/runtime",
        Path(sysconfig.get_path("purelib")): "/deps",
        ROOT / "mosa": "/fixture/mosa",
    }
    for name in (
        "scripts/review_timings.py", "scripts/benchmark_container.py",
        "scripts/benchmark_group_queries.py",
        "scripts/benchmark_mixed_review.py", "scripts/benchmark_assessment_store.py",
        "test_setup/mock_dt.py", "test_setup/mock_workload.py",
        "test_setup/vuln_definitions.json", "data/rescore_rules.json", "pyproject.toml",
    ):
        mounts[ROOT / name] = f"/fixture/{name}"
    image = subprocess.check_output(
        [args.engine, "image", "inspect", "debian:trixie", "--format", "{{.Id}}"], text=True
    ).strip()
    command = [
        args.engine, "run", "--rm", "--network=none", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--user", f"{os.getuid()}:{os.getgid()}",
        "-w", "/tmp", "-e", "PYTHONPATH=/fixture:/deps", "-e", "HOME=/tmp",
    ]
    if args.mixed:
        command.extend(["-e", "MIXED_REVIEW=1"])
    if args.profile:
        command.extend(["-e", "PROFILE_REVIEW=1"])
    for path, target in mounts.items():
        command.extend(["-v", f"{path}:{target}:ro"])
    command.extend([image, "/runtime/bin/python", "-B", "-c",
                    "from scripts.benchmark_container import run; run()",
                    str(args.users), str(args.groups), str(args.rounds)])
    report = json.loads(subprocess.check_output(command, text=True))
    report["image"] = image
    print(json.dumps(report, indent=2))


def serve(users, groups):
    import uvicorn

    from mosa import auth, main
    from scripts.benchmark_group_queries import build_synthetic_groups

    if os.getenv("PROFILE_REVIEW"):
        from scripts.review_timings import install
        install()

    names = [f"reviewer{i}" for i in range(users)]
    Path("data/user_roles.json").write_text(json.dumps(dict.fromkeys(names, "REVIEWER")))
    sessions = []
    for name in names:
        version = auth.access_token_store.record_sign_in(name, None)
        token = auth.issue_session_token(auth.session_config, name, version)
        sessions.append({auth.SESSION_COOKIE: token})
    main.tasks["benchmark"] = {
        "id": "benchmark", "_owners": set(names), "status": "completed",
        "completed_at": datetime.now(UTC), "result_mode": "summary",
        "result": build_synthetic_groups(groups, buckets=min(64, groups)),
    }
    for i, group in enumerate(main.tasks["benchmark"]["result"]):
        group["title"] += f" review-key-{i:06}"
    if os.getenv("MIXED_REVIEW"):
        full = []
        for i, group in enumerate(main.tasks["benchmark"]["result"]):
            project = {"project_uuid": "synthetic", "project_name": "Fixture", "project_version": "1.0"}
            component = {**project, "component_uuid": f"component-{i}", "component_name": "example",
                         "vulnerability_uuid": f"vulnerability-{i}", "finding_uuid": f"synthetic-{i}",
                         "analysis_state": "NOT_SET", "analysis_details": ""}
            full.append({**group, "affected_versions": [{**project, "components": [component]}]})
        main.tasks["benchmark"]["_full_result"] = full
        main.tasks["benchmark"]["_full_result_by_id"] = {g["id"]: g for g in full}
    Path("sessions.json").write_text(json.dumps(sessions))
    uvicorn.run(main.app, host="127.0.0.1", port=8000, access_log=False, log_level="warning")


@contextmanager
def process(*args):
    child = subprocess.Popen([sys.executable, "-B", *args], stdout=sys.stderr)
    try:
        yield child
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


async def wait_ready(child, url):
    import httpx

    async with asyncio.timeout(60), httpx.AsyncClient() as client:
        while child.poll() is None:
            try:
                if (await client.get(url)).status_code == 200:
                    return
            except httpx.TransportError:
                pass
            await asyncio.sleep(0.1)
    raise RuntimeError(f"Server exited before {url} was ready")


async def sync(client, project):
    start = perf_counter()
    result = await client.post("/api/sync/requests", json={"project_uuid": project})
    request_id = result.raise_for_status().json()["requests"][0]["request_id"]
    async with asyncio.timeout(60):
        while True:
            response = await client.get("/api/sync/versions")
            for version in response.raise_for_status().json()["versions"]:
                request = version.get("request") or {}
                if request.get("id") != request_id:
                    continue
                if request["state"] == "done":
                    return perf_counter() - start
                if request["state"] in ("failed", "cancelled"):
                    raise RuntimeError(f"Sync ended with {request['state']}")
            await asyncio.sleep(0.2)


async def collect_updates(lines, project, expected):
    sequences = set()
    async for line in lines:
        if not line.startswith("data: "):
            continue
        event = json.loads(line[6:])
        if event.get("type") != "assessments.changed":
            continue
        data = event["data"]
        if data["origin"] == "local" and project in data["project_uuids"]:
            sequences.add(event["seq"])
            if len(sequences) == expected:
                return sequences
    raise RuntimeError(f"Stream ended after {len(sequences)} of {expected} local updates")


def change(instance, original, text):
    return {
        "instances": [instance], "state": "IN_TRIAGE", "details": text,
        "original_analysis": {instance["finding_uuid"]: original},
    }


async def check_conflict(clients, instance):
    async def read():
        result = await clients[0].post("/api/assessments/details", json={"instances": [instance]})
        return result.raise_for_status().json()[0]["analysis"]

    original = await read()
    responses = await asyncio.gather(*(
        client.post("/api/assessment", json=change(instance, original, f"Concurrent edit {i}"))
        for i, client in enumerate(clients[:2])
    ))
    statuses = [response.status_code for response in responses]
    if sorted(statuses) != [200, 409]:
        raise RuntimeError(f"Expected a single winner, received {statuses}")
    current = await read()
    if (current["mosaRevision"] != original["mosaRevision"] + 1
            or f"Concurrent edit {statuses.index(200)}" not in current["analysisDetails"]):
        raise RuntimeError("The winning assessment was not retained")


async def mixed_workload(clients):
    """Use a real export as the upload. Stop at preview to preserve editor revisions."""
    async def completed(client, route, task_id):
        async with asyncio.timeout(60):
            while True:
                result = (await client.get(f"/api/{route}/tasks/{task_id}")).raise_for_status().json()
                if result["status"] == "completed":
                    return result["result"]
                if result["status"] != "running" and result["status"] != "pending":
                    raise RuntimeError(f"{route} job failed: {result.get('error')}")
                await asyncio.sleep(0.05)

    async def archives(client):
        route = "project-archives"
        response = await client.post(f"/api/{route}/exports", json={
            "project_name": "Vulnerable Project", "versions": ["1.0.0"], "refresh": False,
        })
        task_id = response.raise_for_status().json()["task_id"]
        await completed(client, route, task_id)
        data = (await client.get(f"/api/{route}/tasks/{task_id}/download")).raise_for_status()
        preview = await client.post(f"/api/{route}/imports", files={"file": ("sample.zip", data.content)})
        result = await completed(client, route, preview.raise_for_status().json()["task_id"])
        if result["total_versions"] != 1 or result["project_name"] != "Vulnerable Project":
            raise RuntimeError("Archive round trip changed project selection")
        return len(data.content)

    async def bulk(client):
        response = await client.post("/api/bulk-workflows/assessment-repair/preview-task",
                                     json={"task_id": "benchmark", "filters": {}})
        result = await completed(client, "bulk-workflows", response.raise_for_status().json()["task_id"])
        if result["task_id"] != "benchmark":
            raise RuntimeError("Bulk preview changed task")
        return len(result["items"])

    start = perf_counter()
    async with asyncio.TaskGroup() as jobs:
        archive = jobs.create_task(archives(clients[0]))
        preview = jobs.create_task(bulk(clients[-1]))
    return {"archive_bytes": archive.result(), "bulk_items": preview.result(),
            "seconds": perf_counter() - start}


async def exercise(users, groups, rounds):
    import httpx

    from scripts.benchmark_mixed_review import latency

    samples = {key: [] for key in ("search", "refresh", "read", "save")}
    refused = {"search": 0, "refresh": 0}
    phases = defaultdict(lambda: defaultdict(list))

    async def timed(client, operation, method, path, **kwargs):
        start = perf_counter()
        response = await client.request(method, path, **kwargs)
        if response.status_code == 429 and operation in refused:
            refused[operation] += 1
            return None
        if response.status_code == 422:
            raise RuntimeError(f"{operation} rejected: {response.text[:350]}")
        response.raise_for_status()
        samples[operation].append((perf_counter() - start) * 1000)
        if os.getenv("PROFILE_REVIEW"):
            for field in response.headers["server-timing"].split(","):
                phase, value = field.strip().split(";dur=")
                phases[operation][phase].append(float(value))
        return response.json()

    async def review(user, client):
        instance = instances[user]
        for turn in range(rounds):
            for name, term in (("search", f"review-key-{turn * users + user:06}"),
                               ("refresh", "search-bucket-0")):
                page = await timed(client, name, "GET", PAGE, params={"q": term, "limit": 50})
                if page is not None and not page["items"]:
                    raise RuntimeError("Search lost its results")
            received = await timed(client, "read", "POST", "/api/assessments/details",
                                   json={"instances": [instance]})
            if received[0].get("error"):
                raise RuntimeError(received[0]["error"])
            original = received[0]["analysis"] or {"mosaRevision": 0}
            text = f"Review {user} turn {turn}"
            saved = await timed(client, "save", "POST", "/api/assessment",
                                json=change(instance, original, text))
            if saved[0]["revision"] != original["mosaRevision"] + 1 or text not in saved[0]["new_details"]:
                raise RuntimeError("Unexpected saved assessment")

    async with AsyncExitStack() as stack:
        clients = [await stack.enter_async_context(httpx.AsyncClient(
            base_url=APP, cookies=cookies, timeout=30
        )) for cookies in json.loads(Path("sessions.json").read_text())]
        admin = clients[0]
        async with asyncio.timeout(60):
            while True:
                result = await admin.get("/api/sync/versions")
                if result.status_code == 200 and result.json()["versions"]:
                    break
                await asyncio.sleep(0.25)
        project = next(v["project_uuid"] for v in result.json()["versions"]
                       if v["product_name"] == "Vulnerable Project" and v["version"] == "1.0.0")
        await sync(admin, project)
        async with httpx.AsyncClient() as source:
            findings = (await source.get(f"{SOURCE}/api/v1/finding/project/{project}")).raise_for_status().json()
        instances = [{
            "project_uuid": project, "component_uuid": row["component"]["uuid"],
            "vulnerability_uuid": row["vulnerability"]["uuid"], "finding_uuid": f"finding-{i}",
        } for i, row in enumerate(findings)]
        if len(instances) < users:
            raise RuntimeError(f"Mock project only supports {len(instances)} editors")
        (await admin.get(PAGE, params={"q": "search-bucket-0", "limit": 50})).raise_for_status()
        streams = []
        for client in clients:
            stream = await stack.enter_async_context(client.stream("GET", "/api/events"))
            lines = stream.raise_for_status().aiter_lines()
            async for line in lines:
                if line == "event: hello":
                    break
            else:
                raise RuntimeError("Stream closed before hello")
            streams.append(lines)
        start = perf_counter()
        async with asyncio.TaskGroup() as tasks:
            listeners = [
                tasks.create_task(collect_updates(lines, project, users * rounds))
                for lines in streams
            ]
            background = tasks.create_task(sync(admin, project))
            mixed = tasks.create_task(mixed_workload(clients)) if os.getenv("MIXED_REVIEW") else None
            editors = [tasks.create_task(review(i, client)) for i, client in enumerate(clients)]
            await asyncio.gather(*editors)
            elapsed = perf_counter() - start
            async with asyncio.timeout(10):
                updates = await asyncio.gather(*listeners)
            sync_seconds = await background
        if any(ids != updates[0] for ids in updates):
            raise RuntimeError("Streams received different local changes")
        if users > 1:
            await check_conflict(clients, instances[0])
        status = (await admin.get("/api/performance-status")).raise_for_status().json()
        return {
            **({"mixed": mixed.result(), "review_jobs": status["review_jobs"]} if mixed else {}),
            "runtime": status["python"], "executor": status["group_queries"],
            "schema_version": "mosa.container-review/v1",
            "users": users, "groups": groups, "rounds": rounds,
            "review_seconds": elapsed, "streams_with_updates": len(streams),
            "updates_per_stream": len(updates[0]), "sync_seconds": sync_seconds,
            "same_revision_conflict": "verified" if users > 1 else "skipped",
            "refused": refused,
            "operations": {k: latency(v) for k, v in samples.items()},
            "phases": {
                op: {phase: latency(times) for phase, times in values.items()}
                for op, values in phases.items()
            },
        }


async def scenario(users, groups, rounds):
    with process("-m", "uvicorn", "mock_dt:app", "--port", "8081", "--log-level", "warning") as mock:
        await wait_ready(mock, SOURCE + "/api/version")
        with process("-c", "from scripts.benchmark_container import serve; "
                     f"serve({users}, {groups})") as server:
            await wait_ready(server, APP + "/api/startup")
            async with asyncio.timeout(300):
                return await exercise(users, groups, rounds)


def run():
    os.umask(0o077)
    shutil.copytree(ROOT / "test_setup", "review")
    os.chdir("review")
    shutil.copytree(ROOT / "data", "data")
    os.environ.update(MOSA_SESSION_SECRET_KEY=secrets.token_urlsafe(48),
                      MOSA_DT_API_URL=SOURCE, MOSA_DT_API_KEY="mock_key",
                      MOSA_FRONTEND_URL=APP, MOSA_EXPORT_MODE="manual",
                      MOSA_SSVC_ENRICHMENT_ENABLED="false", MOSA_LOG_LEVEL="WARNING")
    print(json.dumps(asyncio.run(scenario(*map(int, sys.argv[1:])))))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mixed", action="store_true", help="Overlap bulk preview and archive round trip")
    parser.add_argument("--profile", action="store_true", help="Collect server phase timings")
    parser.add_argument("--engine", choices=["docker", "podman"], default="docker")
    parser.add_argument("--users", type=int, default=4)
    parser.add_argument("--groups", type=int, default=5000)
    parser.add_argument("--rounds", type=int, default=10)
    args = parser.parse_args()
    if args.users > 16:
        parser.error("Use at most 16 editors for the mock project")
    if min(args.users, args.rounds) < 1 or args.groups < args.users * args.rounds:
        parser.error("Use positive users and rounds with at least one group per user per round")
    launch(args)
