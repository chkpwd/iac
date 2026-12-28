"""Check one Ansible playbook against live hosts, and apply it only once approved.

The approval ID is the git tree hash of ansible/ on main, so an approval covers
exactly the code that was checked and lapses as soon as that code changes.
"""

import json
import os
import re
import shutil
import subprocess
import sys
import textwrap
import urllib.request
from pathlib import Path

REPO = os.environ.get("REPO_URL", "https://github.com/chkpwd/iac.git")
WORK = Path(os.environ.get("WORK_DIR", "/work"))
PEM = re.compile(r"(-----BEGIN [^-]+-----)(.*)(-----END [^-]+-----)", re.DOTALL)
RECAP = re.compile(r"^(\S+)\s+: ok=\d+\s+changed=(\d+)\s+unreachable=(\d+)\s+failed=(\d+)")


def git(*args):
    return subprocess.run(
        ["git", *args], check=True, stdout=subprocess.PIPE, text=True
    ).stdout.strip()


def parse_recap(lines):
    """Return {host: (changed, unreachable, failed)} from Ansible's play recap."""
    hosts = {}
    for line in lines:
        if match := RECAP.match(line):
            hosts[match[1]] = tuple(int(n) for n in match.groups()[1:])
    return hosts


def normalize_key(text):
    """Restore the line breaks that bws-cache turns into spaces."""
    match = PEM.search(text)
    if not match:
        raise ValueError("SSH key file holds no PEM private key")
    begin, body, end = match.groups()
    return "\n".join([begin, *textwrap.wrap("".join(body.split()), 70), end]) + "\n"


def run_playbook(cwd, playbook, limit, check):
    command = ["ansible-playbook", playbook, "-i", "inventory/static.yml", "--limit", limit]
    if check:
        command.append("--check")
    if extra := os.environ.get("EXTRA_VARS"):
        command += ["--extra-vars", extra]
    env = {**os.environ, "ANSIBLE_NOCOLOR": "1", "ANSIBLE_LOCAL_TEMP": str(WORK / "tmp")}
    if key := os.environ.get("SSH_KEY_FILE"):
        # ssh rejects keys that other users can read.
        private_key = WORK / "ssh-key"
        private_key.touch(mode=0o600)
        private_key.write_text(normalize_key(Path(key).read_text()))
        env["ANSIBLE_PRIVATE_KEY_FILE"] = str(private_key)
    lines = []
    with subprocess.Popen(
        command, cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
    ) as process:
        for line in process.stdout:
            print(line, end="", flush=True)
            lines.append(line)
    return process.returncode, parse_recap(lines)


def notify(message):
    print(message, flush=True)
    url = os.environ.get("DISCORD_WEBHOOK_URL")
    if not url:
        return
    request = urllib.request.Request(
        url,
        data=json.dumps({"username": "ansible-runner", "content": message}).encode(),
        headers={"Content-Type": "application/json", "User-Agent": "ansible-runner"},
    )
    try:
        urllib.request.urlopen(request, timeout=30).close()
    except OSError as error:
        # Keep the URL out of the log: it is a secret.
        print(f"Discord notification failed: {type(error).__name__}", file=sys.stderr)


def main():
    name = os.environ["RUN_NAME"]
    checkout = WORK / "iac"
    shutil.rmtree(checkout, ignore_errors=True)
    git("clone", "--quiet", "--depth=1", "--branch=main", REPO, str(checkout))
    plan_id = git("-C", str(checkout), "rev-parse", "HEAD:ansible")[:12]
    apply = os.environ.get("APPROVE_PLAN", "") == plan_id
    print(f"{name}: plan {plan_id}, {'applying' if apply else 'checking only'}", flush=True)

    code, hosts = run_playbook(
        checkout / "ansible", os.environ["PLAYBOOK"], os.environ["LIMIT"], check=not apply
    )
    changed = sum(host[0] for host in hosts.values())
    if code != 0 or not hosts:
        notify(f"❌ Ansible `{name}` {'apply' if apply else 'check'} failed. See the job log.")
        return code or 1
    if apply:
        if changed:
            notify(f"✅ Ansible `{name}` applied plan `{plan_id}`: {changed} task(s) changed.")
    elif changed:
        notify(
            f"📋 Ansible `{name}` would change {changed} task(s) on {', '.join(hosts)}. "
            f"To approve, set `APPROVE_PLAN` to `{plan_id}`. Details are in the job log."
        )
    else:
        print("No changes.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
