"""Docker security audit. Static review of Dockerfiles and compose files works without Docker. Live checks (option live=true)
need the docker CLI AND a reachable daemon, verified by a real `docker info`; otherwise they are reported as unavailable.
Compose analysis is line/indent based (stdlib only), not a full YAML parser; the report says so."""
from __future__ import annotations

import json
import re

from ..plugin import FILE, HOST, Module, ModuleOutput, finding

SECRET_RE = re.compile(r"(PASS(WORD)?|SECRET|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY)", re.I)


def audit_dockerfile(text: str, asset: str):
    fs = []
    lines = [(i + 1, l.strip()) for i, l in enumerate(text.splitlines()) if l.strip() and not l.strip().startswith("#")]
    user, from_count = None, 0
    healthcheck = False
    for n, l in lines:
        u = l.upper()
        ev = [("Dockerfile", f"line {n}: {l[:160]}")]
        if u.startswith("FROM "):
            from_count += 1
            img = l.split()[1] if len(l.split()) > 1 else ""
            if img.lower() != "scratch" and not img.startswith("$") and (":" not in img.split("/")[-1] or img.endswith(":latest")) and "@sha256:" not in img:
                fs.append(finding("DKR-LATEST", f"Unpinned base image: {img}", "medium", asset, "Untagged or :latest images change without notice.",
                                  "Pin a specific version tag, ideally a digest.", "docker", evidence=ev, port=n))
        elif u.startswith("USER "):
            user = l.split(None, 1)[1].strip()
        elif u.startswith("HEALTHCHECK"):
            healthcheck = True
        elif u.startswith("ADD ") and re.search(r"https?://", l):
            fs.append(finding("DKR-ADD-URL", "ADD fetches a remote URL", "medium", asset, "ADD from a URL is not verified and not cached predictably.",
                              "Use curl/wget with a checksum check, or COPY a verified artifact.", "docker", evidence=ev, port=n))
        elif u.startswith(("ENV ", "ARG ")) and SECRET_RE.search(l.split("=")[0] if "=" in l else l.split()[1] if len(l.split()) > 1 else "") and "=" in l and l.split("=", 1)[1].strip():
            fs.append(finding("DKR-SECRET", "Secret-like value baked into the image", "high", asset, "ENV/ARG values are stored in image layers and history.",
                              "Pass secrets at runtime (secrets, env_file) or use BuildKit secret mounts.", "docker", evidence=[("Dockerfile", f"line {n}: {l.split('=')[0]}=<redacted>")], port=n))
        elif u.startswith("EXPOSE") and re.search(r"\b(22|23)\b", l):
            fs.append(finding("DKR-EXPOSE-SSH", "SSH/telnet port exposed", "medium", asset, "Containers should not run remote shells.", "Use docker exec / orchestrator access.",
                              "docker", evidence=ev, port=n))
        if u.startswith("RUN "):
            if re.search(r"(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh", l):
                fs.append(finding("DKR-PIPE-SH", "Remote script piped into a shell", "high", asset, "Executes unverified code at build time.",
                                  "Download, verify checksum/signature, then run.", "docker", evidence=ev, port=n))
            if re.search(r"chmod\s+(-R\s+)?(0?777|a\+rwx)", l):
                fs.append(finding("DKR-CHMOD777", "World-writable permissions set", "medium", asset, "chmod 777 lets any process modify files.",
                                  "Use the minimum mode and a dedicated user.", "docker", evidence=ev, port=n))
            if re.search(r"\bsudo\b", l):
                fs.append(finding("DKR-SUDO", "sudo used inside the image", "low", asset, "sudo is unnecessary during build and enlarges the attack surface.",
                                  "Run RUN steps as root and drop to USER at the end.", "docker", evidence=ev, port=n))
            if "apt-get install" in l and "--no-install-recommends" not in l:
                fs.append(finding("DKR-APT", "apt-get install without --no-install-recommends", "info", asset, "Pulls in extra packages, increasing size and attack surface.",
                                  "Add --no-install-recommends and clean apt lists.", "docker", evidence=ev, port=n, conf="medium"))
    if from_count and (user is None or user.split(":")[0].lower() in ("root", "0")):
        fs.append(finding("DKR-ROOT", "Container runs as root", "high" if user is None else "high", asset,
                          "No non-root USER is set; a compromise of the app is root inside the container.", "Create an unprivileged user and add USER <name>.",
                          "docker", evidence=[("Dockerfile", f"final USER: {user or '(none)'}")]))
    if from_count and not healthcheck:
        fs.append(finding("DKR-HEALTH", "No HEALTHCHECK defined", "info", asset, "The runtime cannot tell when the service is unhealthy.",
                          "Add a HEALTHCHECK.", "docker", conf="medium", evidence=[("Dockerfile", "no HEALTHCHECK instruction")]))
    return fs


def _services(text: str):
    """-> {service: [(lineno, indent, stripped line)]} for a compose file (indent-based)."""
    svc, cur, in_services, base = {}, None, False, None
    for i, raw in enumerate(text.splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        ind = len(raw) - len(raw.lstrip())
        line = raw.strip()
        if ind == 0:
            in_services = line.rstrip(":") == "services"
            cur = None
            continue
        if in_services:
            if base is None:
                base = ind
            if ind == base and line.endswith(":"):
                cur = line[:-1].strip().strip("'\"")
                svc[cur] = []
                continue
            if cur:
                svc[cur].append((i, ind, line))
    return svc


def audit_compose(text: str, asset: str):
    fs = []
    for name, lines in _services(text).items():
        a = f"{asset}#{name}"
        body = "\n".join(l for _, _, l in lines)
        def mk(rule, title, sev, desc, fix, n, l, conf="high"):
            fs.append(finding(rule, title, sev, a, desc, fix, "docker", evidence=[("compose", f"line {n}: {l[:160]}")], port=n, conf=conf))
        for n, ind, l in lines:
            if re.match(r"privileged:\s*true", l, re.I):
                mk("DKR-PRIV", "Container runs privileged", "critical", "privileged: true gives the container nearly all host capabilities and device access.",
                   "Remove it; add only the specific capabilities needed.", n, l)
            if "docker.sock" in l:
                mk("DKR-SOCK", "Docker socket mounted into a container", "critical", "Access to docker.sock is root-equivalent on the host.",
                   "Remove the mount, or use a restricted socket proxy after a security review.", n, l)
            if re.match(r"network_mode:\s*['\"]?host", l, re.I):
                mk("DKR-NETHOST", "Host network mode", "high", "The container shares the host network stack and can reach loopback services.", "Use a bridge network and publish required ports.", n, l)
            if re.match(r"pid:\s*['\"]?host", l, re.I):
                mk("DKR-PIDHOST", "Host PID namespace", "high", "The container can see and signal host processes.", "Remove pid: host.", n, l)
            if re.match(r"-?\s*(SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE)\b", l) and "cap_add" in body:
                mk("DKR-CAPADD", f"Dangerous capability added ({l.strip('- ')})", "high", "Broad capabilities weaken container isolation.", "Drop to the minimal set.", n, l, "medium")
            if re.match(r"-?\s*['\"]?(0\.0\.0\.0:)?\d+:\d+['\"]?$", l.strip("- ").strip()) or re.match(r"-\s*['\"]?0\.0\.0\.0:", l):
                mk("DKR-PORT-ALL", "Port published on all interfaces", "low", "Ports without an IP are bound to 0.0.0.0.", "Bind to 127.0.0.1 (e.g. 127.0.0.1:8000:8000) unless public.", n, l, "medium")
            m = re.match(r"image:\s*['\"]?([^'\"\s]+)", l)
            if m and (":" not in m.group(1).split("/")[-1] or m.group(1).endswith(":latest")) and "@sha256:" not in m.group(1):
                mk("DKR-LATEST", f"Unpinned image: {m.group(1)}", "medium", "Untagged or :latest images change without notice.", "Pin a version tag or digest.", n, l)
            m = re.match(r"-?\s*['\"]?([A-Z0-9_]*(?:PASS|SECRET|TOKEN|KEY)[A-Z0-9_]*)=([^$\s'\"][^'\"]*)", l, re.I) or \
                re.match(r"([A-Z0-9_]*(?:PASS|SECRET|TOKEN|KEY)[A-Z0-9_]*):\s*['\"]?([^$\s'\"][^'\"]*)", l, re.I)
            if m and not m.group(2).startswith("${"):
                fs.append(finding("DKR-ENV-SECRET", "Hard-coded secret in compose environment", "high", a, "Secrets in compose files end up in version control.",
                                  "Use ${VAR} from an untracked .env file or Docker secrets.", "docker", port=n,
                                  evidence=[("compose", f"line {n}: {m.group(1)}=<redacted>")]))
        if not re.search(r"^user:", body, re.M):
            fs.append(finding("DKR-NOUSER", "No user set for service", "low", a, "Without user:, the image default (often root) applies.", "Set user: to an unprivileged uid.",
                              "docker", conf="low", verification="inferred", evidence=[("compose", f"service {name}: no user: key (the image may set USER itself)")]))
        if not re.search(r"read_only:\s*true", body):
            fs.append(finding("DKR-RW", "Root filesystem is writable", "info", a, "A read-only root filesystem limits what an attacker can persist.", "Set read_only: true and use tmpfs/volumes.",
                              "docker", conf="medium", evidence=[("compose", f"service {name}: no read_only: true")]))
        if "no-new-privileges" not in body:
            fs.append(finding("DKR-NNP", "no-new-privileges not set", "low", a, "setuid binaries can still raise privileges.", "Add security_opt: [no-new-privileges:true].",
                              "docker", conf="medium", evidence=[("compose", f"service {name}: no no-new-privileges")]))
    return fs


def audit_inspect(inspect_json: list[dict]):
    """Live container review from `docker inspect` JSON."""
    fs = []
    for c in inspect_json:
        name = (c.get("Name") or c.get("Id", "")[:12]).lstrip("/")
        hc = c.get("HostConfig", {}) or {}
        ev = lambda k, v: [("docker inspect", f"{name}: {k}={v}")]
        if hc.get("Privileged"):
            fs.append(finding("DKR-LIVE-PRIV", f"Running container is privileged: {name}", "critical", name, "Full host capabilities.", "Recreate without --privileged.", "docker", evidence=ev("Privileged", True)))
        if any("docker.sock" in (m.get("Source", "") + m.get("Destination", "")) for m in c.get("Mounts", []) or []):
            fs.append(finding("DKR-LIVE-SOCK", f"docker.sock mounted in {name}", "critical", name, "Root-equivalent on the host.", "Remove the mount.", "docker", evidence=ev("Mounts", "docker.sock")))
        if hc.get("NetworkMode") == "host":
            fs.append(finding("DKR-LIVE-NETHOST", f"Host network mode: {name}", "high", name, "Shares the host network.", "Use a bridge network.", "docker", evidence=ev("NetworkMode", "host")))
        if not (c.get("Config", {}) or {}).get("User"):
            fs.append(finding("DKR-LIVE-ROOT", f"Container runs as root: {name}", "medium", name, "No user configured.", "Set a non-root user.", "docker", conf="medium", evidence=ev("User", "(root)")))
    return fs


class DockerAudit(Module):
    id, name, name_ar = "docker_audit", "Docker Security Audit", "تدقيق أمان Docker"
    description = "Static audit of Dockerfile/compose files (always works). Optional live audit of running containers when the docker daemon is reachable."
    kind, tools = FILE, ["docker"]
    privileged_ops = "Reading the Docker daemon requires the docker group, which is root-equivalent: live mode is opt-in"

    async def run(self, ctx):
        out = ModuleOutput()
        audited = []
        for t in ctx.targets:
            ok, why, p = ctx.policy.check_file(t)
            if not ok:
                raise PermissionError(f"{t}: {why}")
            text = p.read_text(errors="replace")
            name = p.name.lower()
            if name.startswith("dockerfile") or name.endswith(".dockerfile"):
                out.findings += audit_dockerfile(text, p.name)
                audited.append({"file": p.name, "type": "dockerfile"})
            elif name.endswith((".yml", ".yaml")):
                out.findings += audit_compose(text, p.name)
                audited.append({"file": p.name, "type": "compose"})
            else:
                out.warnings.append(f"{p.name}: not a Dockerfile or compose file, skipped")
        out.data["audited"] = audited
        if ctx.options.get("live"):
            ok, why = ctx.policy.check_host()
            if not ok:
                raise PermissionError(why)
            st = ctx.registry.verify("docker")
            if not st.available:
                out.warnings.append(f"live Docker audit skipped: docker is {st.state} ({st.detail})")
            else:
                ids = ctx.run_tool("docker", ["ps", "-q"], timeout=30).stdout.split()
                if ids:
                    r = ctx.run_tool("docker", ["inspect"] + ids[:100], timeout=60)
                    out.tools_used.append("docker")
                    try:
                        out.findings += audit_inspect(json.loads(r.stdout))
                    except json.JSONDecodeError:
                        out.errors.append("docker inspect returned invalid JSON")
                out.data["live_containers"] = len(ids)
        else:
            out.notes.append("live container audit not requested (option live=true)")
        out.notes.append("compose analysis is pattern-based (stdlib), not a full YAML parser")
        return out
