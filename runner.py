#!/usr/bin/env python3
"""
runner.py — Host-side driver for the vuln-workflow Docker container.

Usage:
  # Build the image (first time or after Dockerfile changes)
  python3 runner.py build

  # Live web hunt
  python3 runner.py web --target example.com --platform h1

  # Static source-code audit
  python3 runner.py code --repo /path/to/cloned/repo --platform intigriti

  # Drop into an interactive shell inside the container
  python3 runner.py shell
"""

import os
import sys
import time
import platform
import argparse
import subprocess
from pathlib import Path
from datetime import datetime

IMAGE      = "vuln-workflow"
CONTAINER  = "vuln-runner"           # persistent container name
REPO_ROOT  = Path(__file__).parent
REPORTS    = REPO_ROOT / "reports"
AWS_DIR    = Path.home() / ".aws"


def docker(*args, interactive=False, capture=False):
    """Run a docker command. Streams output by default."""
    cmd = ["docker", *args]
    if interactive:
        return subprocess.call(cmd)
    if capture:
        r = subprocess.run(cmd, capture_output=True, text=True)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    return subprocess.call(cmd)


def ensure_container_running():
    """Start the persistent container if it's not already running."""
    stdout, _, _ = docker("inspect", "--format", "{{.State.Status}}", CONTAINER, capture=True)
    if stdout == "running":
        return
    if stdout == "exited":
        print(f"[runner] Restarting stopped container '{CONTAINER}'...")
        docker("start", CONTAINER)
        _wait_for_container()
        return

    # Container doesn't exist — create it
    print(f"[runner] Creating persistent container '{CONTAINER}'...")
    REPORTS.mkdir(parents=True, exist_ok=True)
    mounts = [
        "-v", f"{REPORTS}:/reports",
    ]
    if AWS_DIR.exists():
        mounts += ["-v", f"{AWS_DIR}:/root/.aws:ro"]

    # --network host works on Linux only; on macOS Docker Desktop it's silently ignored
    # Use bridge + explicit DNS so scanning tools still have external internet access
    if platform.system() == "Linux":
        network_flags = ["--network", "host"]
    else:
        print("[runner] Note: --network host not supported on macOS — using bridge mode (DNS: 8.8.8.8)")
        network_flags = ["--network", "bridge", "--dns", "8.8.8.8"]

    docker(
        "run", "-d",
        "--name", CONTAINER,
        *network_flags,
        *mounts,
        "--entrypoint", "sleep",
        IMAGE, "infinity",
    )
    _wait_for_container()


def _wait_for_container(max_wait: int = 15):
    """Block until the container reaches 'running' state (handles async docker start)."""
    for _ in range(max_wait * 2):
        stdout, _, _ = docker("inspect", "--format", "{{.State.Status}}", CONTAINER, capture=True)
        if stdout == "running":
            return
        time.sleep(0.5)
    print(f"[runner] ERROR: Container '{CONTAINER}' failed to reach 'running' within {max_wait}s.")
    sys.exit(1)


def cmd_build(args):
    """Build (or rebuild) the Docker image."""
    print(f"[runner] Building image '{IMAGE}' ...")
    rc = docker("build", "-t", IMAGE, str(REPO_ROOT))
    if rc != 0:
        sys.exit(rc)
    print(f"[runner] Build complete.")


def cmd_web(args):
    """Run web_hunter.py inside the container."""
    ensure_container_running()

    web_args = [
        "web_hunter.py",
        "--target", args.target,
        "--platform", args.platform,
        "--confirm-authorized",
        "--output", f"/reports/web/{args.target}/{datetime.now().strftime('%Y%m%d_%H%M%S')}",
    ]
    if args.phase and args.phase != "all":
        web_args += ["--phase", args.phase]
    if args.scope_file:
        # Copy scope file into container first
        docker("cp", args.scope_file, f"{CONTAINER}:/tmp/scope.txt")
        web_args += ["--scope-file", "/tmp/scope.txt"]

    print(f"[runner] Starting web hunt: {args.target}")
    rc = docker("exec", "-it", CONTAINER, "python3", *web_args, interactive=True)
    print(f"\n[runner] Reports saved to: {REPORTS}/web/{args.target}/")
    sys.exit(rc)


def cmd_code(args):
    """Run workflow.py (static code audit) inside the container."""
    ensure_container_running()

    repo = Path(args.repo).resolve()
    if not repo.exists():
        print(f"[runner] ERROR: repo path not found: {repo}")
        sys.exit(1)

    container_repo = f"/tmp/repos/{repo.name}"

    container_repo = f"/tmp/repos/{repo.name}"
    print(f"[runner] Copying repo into container...")
    docker("exec", CONTAINER, "mkdir", "-p", "/tmp/repos")
    # Remove destination first to prevent docker cp double-nesting on repeated runs
    # (if /tmp/repos/myrepo already exists, docker cp would create /tmp/repos/myrepo/myrepo)
    docker("exec", CONTAINER, "rm", "-rf", container_repo)
    docker("cp", str(repo), f"{CONTAINER}:{container_repo}")

    output_path = f"/reports/code/{repo.name}/{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    code_args = [
        "workflow.py",
        container_repo,
        "--output", output_path,
        "--platform", args.platform,
    ]
    if args.skip_semgrep:
        code_args.append("--skip-semgrep")

    print(f"[runner] Starting code audit: {repo.name}")
    rc = docker("exec", "-it", CONTAINER, "python3", *code_args, interactive=True)
    print(f"\n[runner] Reports saved to: {REPORTS}/code/{repo.name}/")
    sys.exit(rc)


def cmd_shell(args):
    """Drop into an interactive bash shell inside the container."""
    ensure_container_running()
    print(f"[runner] Opening shell in '{CONTAINER}' (type 'exit' to leave)...")
    docker("exec", "-it", CONTAINER, "bash", interactive=True)


def cmd_stop(args):
    """Stop and remove the persistent container."""
    print(f"[runner] Stopping '{CONTAINER}'...")
    docker("stop", CONTAINER)
    docker("rm", CONTAINER)
    print("[runner] Done.")


def cmd_logs(args):
    """Tail container logs."""
    docker("logs", "--tail", "100", "-f", CONTAINER)


# ── CLI ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="vuln-workflow Docker runner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("build", help="Build the Docker image")

    p_web = sub.add_parser("web", help="Live web bug bounty hunt")
    p_web.add_argument("--target", required=True, help="Target domain")
    p_web.add_argument("--platform", default="h1",
                       choices=["h1", "intigriti", "bugcrowd", "immunefi", "generic"])
    p_web.add_argument("--phase", choices=["all", "recon", "scan", "ai"], default=None,
                       help="Phase to run (default: all)")
    p_web.add_argument("--scope-file", help="Path to scope file on host")

    p_code = sub.add_parser("code", help="Static source-code vulnerability audit")
    p_code.add_argument("--repo", required=True, help="Path to repo on host")
    p_code.add_argument("--platform", default="intigriti",
                        choices=["intigriti", "h1", "bugcrowd", "immunefi", "generic"])
    p_code.add_argument("--skip-semgrep", action="store_true")

    sub.add_parser("shell", help="Open interactive shell in container")
    sub.add_parser("stop",  help="Stop and remove persistent container")
    sub.add_parser("logs",  help="Tail container logs")

    args = parser.parse_args()

    dispatch = {
        "build": cmd_build,
        "web":   cmd_web,
        "code":  cmd_code,
        "shell": cmd_shell,
        "stop":  cmd_stop,
        "logs":  cmd_logs,
    }
    dispatch[args.cmd](args)


if __name__ == "__main__":
    main()
