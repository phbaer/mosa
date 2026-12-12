"""Own the API subprocess so no worker holds instance files during restore."""
import fcntl
import os
import signal
import subprocess
import sys
import time

from ..instance_stores import resolve_instance_stores
from . import maintenance
from .upgrade import prepare_upgrade


def supervise(command):
    directory = maintenance.control_dir()
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if directory.is_symlink() or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RuntimeError("Maintenance control directory must be private and owned by mosa")
    stopping = False
    child = None

    def stop_requested(*_):
        nonlocal stopping
        stopping = True
        if child and child.poll() is None:
            child.terminate()

    def stop_child():
        nonlocal child
        if child is not None:
            child.terminate()
            child.wait()
            child = None
        if stopping:
            raise RuntimeError("Service is shutting down")

    signal.signal(signal.SIGTERM, stop_requested)
    signal.signal(signal.SIGINT, stop_requested)
    with (directory / "supervisor.lock").open("ab") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prepare_upgrade()
        maintenance.initialize()
        try:
            while not stopping:
                job = maintenance.latest()
                if job and job["state"] == "queued":
                    maintenance.apply(job, stop_child)
                if child is None and not stopping:
                    if resolve_instance_stores().journals():
                        print("Restore journal is present. Use mosa.backup recover before restarting.", file=sys.stderr)
                        return 1
                    task = maintenance.latest()
                    env = os.environ.copy()
                    env.pop("MOSA_RESTORE_JOB", None)
                    if task and task["state"] == "starting":
                        env["MOSA_RESTORE_JOB"] = task["id"]
                    child = subprocess.Popen(command, env=env)
                if child is not None and child.poll() is not None:
                    task = maintenance.latest()
                    if task and task["state"] == "starting":
                        maintenance.update(task["id"], "failed", "Restored files, but the backend exited during startup.")
                    return child.returncode
                time.sleep(1)
        finally:
            if child is not None and child.poll() is None:
                child.terminate()
                child.wait()
    return 0


if __name__ == "__main__":
    sys.exit(supervise(sys.argv[1:]))
