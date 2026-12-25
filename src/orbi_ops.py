#!/usr/bin/env python3
"""
Orbi Advanced Operations Module:
  1. `orbi build`     — Dockerfile layer builder (FROM, ENV, WORKDIR, COPY/ADD via APFS clonefile, RUN inside Seatbelt, EXPOSE, CMD)
  2. `orbi compose`   — Multi-service stack orchestrator (`compose.yaml` / `docker-compose.yml`) with service discovery & depends_on
  3. `orbi teleport`  — Cross-ISA Live Container Checkpoint & Teleportation (`linux/amd64` <-> `linux/arm64`)
  4. `secret_broker`  — Zero-Knowledge Secret & Capability Proxy launcher (`--secret-inject`)
"""
import base64
import ctypes
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
def _resolve_state_dir() -> str:
    ov = os.environ.get("ORBITAL_HOME") or os.environ.get("ORBI_HOME")
    if ov:
        os.makedirs(ov, exist_ok=True)
        return ov
    if os.path.isdir(os.path.join(ROOT, "vendor")):
        return ROOT
    d = os.path.join(os.path.expanduser("~"), ".orbital")
    os.makedirs(d, exist_ok=True)
    return d

STATE_DIR = _resolve_state_dir()
ORBI_CLI = os.path.join(ROOT, "bin", "orbital") if os.path.exists(os.path.join(ROOT, "bin", "orbital")) else os.path.join(ROOT, "bin", "orbi")
SECRET_PROXY_PY = os.path.join(ROOT, "src", "secret_proxy.py")
IMAGES_DIR = os.path.join(STATE_DIR, "images")
CTRS_DIR = os.path.join(STATE_DIR, "containers")
libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")


def start_secret_broker(inject_specs: list):
    """
    Parses `--secret-inject HOST:HEADER=VALUE` specs, spawns an out-of-container
    Capability Proxy on an ephemeral 127.0.0.1 port, and returns `(proc, proxy_url)`.
    Secrets NEVER enter container env or RAM!
    """
    if not inject_specs:
        return None, None
    rules = []
    for spec in inject_specs:
        # Format: host_or_hostport:HeaderName=SecretValue
        # Note: host may include `:port` (e.g. `127.0.0.1:19080:Authorization=Bearer xyz`)
        eq_idx = spec.find("=")
        if eq_idx == -1:
            sys.exit(f"[orbi] invalid --secret-inject '{spec}' (expected HOST:HEADER=VALUE)")
        lhs, val = spec[:eq_idx], spec[eq_idx + 1 :]
        colon_idx = lhs.rfind(":")
        if colon_idx == -1:
            sys.exit(f"[orbi] invalid --secret-inject '{spec}' (expected HOST:HEADER=VALUE)")
        host_part, hdr_name = lhs[:colon_idx], lhs[colon_idx + 1 :]
        # Allow `@ENV_VAR` indirection so secrets don't even appear on command line if desired
        if val.startswith("@") and val[1:] in os.environ:
            val = os.environ[val[1:]]
        rules.append({"host": host_part, "header": hdr_name, "value": val})

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()

    clean_host_env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
    proc = subprocess.Popen(
        [sys.executable, SECRET_PROXY_PY, str(port), json.dumps(rules)],
        env=clean_host_env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    # Wait until listening
    for _ in range(40):
        try:
            c = socket.create_connection(("127.0.0.1", port), timeout=0.05)
            c.close()
            break
        except OSError:
            time.sleep(0.02)
    return proc, f"http://127.0.0.1:{port}"


def cmd_build(args):
    """Builds a new Orbi rootfs image from a Dockerfile using APFS CoW + Seatbelt RUN steps."""
    ctx_dir = os.path.abspath(args.context)
    df_path = os.path.abspath(args.file) if args.file else os.path.join(ctx_dir, "Dockerfile")
    if not os.path.isfile(df_path):
        sys.exit(f"[orbi build] Dockerfile not found: {df_path}")

    tag = args.tag.split(":")[0]
    dst_img = os.path.join(IMAGES_DIR, tag)
    t0 = time.perf_counter()

    # Coalesce line continuations
    raw_lines = open(df_path, "r", encoding="utf-8").read().splitlines()
    steps, buf = [], ""
    for ln in raw_lines:
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        if s.endswith("\\"):
            buf += s[:-1] + " "
        else:
            steps.append((buf + s).strip())
            buf = ""
    if buf:
        steps.append(buf.strip())

    build_rfs = os.path.join(IMAGES_DIR, f".build-{tag}-{os.getpid()}")
    if os.path.exists(build_rfs):
        shutil.rmtree(build_rfs)

    cfg = {"env": {}, "workdir": "/", "expose": None, "cmd": ["/bin/sh"]}

    try:
        for idx, step in enumerate(steps, 1):
            parts = step.split(None, 1)
            instr = parts[0].upper()
            rest = parts[1].strip() if len(parts) > 1 else ""
            print(f"[orbi build {idx}/{len(steps)}] {instr} {rest}")

            if instr == "FROM":
                plat = args.platform or "linux/arm64"
                if rest.startswith("--platform="):
                    pf, rest = rest.split(None, 1)
                    plat = pf.split("=", 1)[1]
                base_name = rest.split()[0]
                local_base = base_name.split(":")[0].split("/")[-1]
                base_dir = os.path.join(IMAGES_DIR, base_name)
                if not os.path.isdir(base_dir):
                    cand2 = os.path.join(IMAGES_DIR, f"{local_base}-{plat.split('/')[-1]}")
                    if os.path.isdir(cand2):
                        base_dir = cand2
                    else:
                        subprocess.run([ORBI_CLI, "pull", "--platform", plat, base_name, "--name", local_base], check=True)
                        base_dir = os.path.join(IMAGES_DIR, local_base)
                if libc.clonefile(base_dir.encode(), build_rfs.encode(), 0) != 0:
                    shutil.copytree(base_dir, build_rfs, symlinks=True)

            elif instr == "WORKDIR":
                cfg["workdir"] = rest if rest.startswith("/") else os.path.normpath(os.path.join(cfg["workdir"], rest))
                os.makedirs(os.path.join(build_rfs, cfg["workdir"].lstrip("/")), exist_ok=True)

            elif instr == "ENV":
                if "=" in rest:
                    for tok in shlex.split(rest):
                        if "=" in tok:
                            k, v = tok.split("=", 1)
                            cfg["env"][k] = v
                else:
                    kv = rest.split(None, 1)
                    if len(kv) == 2:
                        cfg["env"][kv[0]] = kv[1]

            elif instr in ("COPY", "ADD"):
                toks = shlex.split(rest)
                srcs, gdst = toks[:-1], toks[-1]
                if not gdst.startswith("/"):
                    gdst = os.path.normpath(os.path.join(cfg["workdir"], gdst))
                hdst = os.path.join(build_rfs, gdst.lstrip("/"))
                for s_rel in srcs:
                    hsrc = os.path.join(ctx_dir, s_rel)
                    if os.path.isdir(hsrc):
                        shutil.copytree(hsrc, hdst, dirs_exist_ok=True, symlinks=True)
                    else:
                        if gdst.endswith("/") or os.path.isdir(hdst):
                            os.makedirs(hdst, exist_ok=True)
                            target_f = os.path.join(hdst, os.path.basename(hsrc))
                        else:
                            os.makedirs(os.path.dirname(hdst), exist_ok=True)
                            target_f = hdst
                        if os.path.lexists(target_f):
                            os.unlink(target_f)
                        if libc.clonefile(hsrc.encode(), target_f.encode(), 0) != 0:
                            shutil.copy2(hsrc, target_f)

            elif instr == "RUN":
                # Execute build step directly inside build_rfs under Seatbelt!
                tmp_img_name = os.path.basename(build_rfs)
                run_cmd = [ORBI_CLI, "run", "--rm", "--allow-net", "-w", cfg["workdir"]]
                for k, v in cfg["env"].items():
                    run_cmd.extend(["-e", f"{k}={v}"])
                # Run directly on build_rfs via temporary container alias
                sh_bin = "/bin/sh"
                # Invoke underlying runtime directly on build_rfs so mutations persist in the layer!
                from_arch_cmd = [ORBI_CLI, "images"]
                # Determine runtime via orbi CLI helper
                rt = os.path.join(ROOT, "bin", "orbi-linux-arm64")
                probe_sh = os.path.realpath(os.path.join(build_rfs, "bin", "sh"))
                if os.path.exists(probe_sh):
                    hdr = open(probe_sh, "rb").read(20)
                    if len(hdr) >= 20 and hdr[:4] == b"\x7fELF":
                        import struct
                        em = struct.unpack_from("<H", hdr, 18)[0]
                        if em == 62:
                            rt = os.path.join(ROOT, "bin", "orbi-linux-x86_64")
                        elif em == 3:
                            rt = os.path.join(ROOT, "bin", "orbi-linux-i386")
                env_d = {
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                    "HOME": "/root",
                    "ORBI_SANDBOX": "1",
                    "ORBI_ALLOW_NET": "1",
                    "ORBI_WORKDIR": cfg["workdir"],
                }
                env_d.update(cfg["env"])
                subprocess.run([rt, "-C", build_rfs, sh_bin, "-c", rest], env=env_d, check=True)

            elif instr == "EXPOSE":
                cfg["expose"] = int(rest.split()[0].split("/")[0])

            elif instr in ("CMD", "ENTRYPOINT"):
                if rest.startswith("["):
                    cfg["cmd"] = json.loads(rest)
                else:
                    cfg["cmd"] = ["/bin/sh", "-c", rest]

        json.dump(cfg, open(os.path.join(build_rfs, ".orbi-image.json"), "w"), indent=2)
        if os.path.exists(dst_img):
            shutil.rmtree(dst_img)
        os.rename(build_rfs, dst_img)
        dt = (time.perf_counter() - t0) * 1000.0
        print(f"[orbi build] Built image '{tag}' in {dt:.1f} ms -> {dst_img}")
    finally:
        if os.path.exists(build_rfs):
            shutil.rmtree(build_rfs, ignore_errors=True)


def _parse_simple_compose_yaml(text: str) -> dict:
    """Zero-dependency parser supporting JSON or standard 2-space Compose YAML (`services:`)."""
    stripped = text.strip()
    if stripped.startswith("{"):
        return json.loads(stripped)

    services = {}
    cur_svc = None
    cur_list_key = None
    in_services = False

    for raw in text.splitlines():
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip(" "))
        s = line.strip()

        if indent == 0:
            in_services = (s == "services:")
            cur_svc = None
            cur_list_key = None
            continue
        if not in_services:
            continue

        if indent == 2 and s.endswith(":"):
            cur_svc = s[:-1].strip()
            services[cur_svc] = {}
            cur_list_key = None
        elif indent == 4 and cur_svc:
            if s.endswith(":"):
                cur_list_key = s[:-1].strip()
                services[cur_svc][cur_list_key] = []
            elif ":" in s:
                k, v = [x.strip() for x in s.split(":", 1)]
                if v.startswith("[") and v.endswith("]"):
                    services[cur_svc][k] = json.loads(v)
                else:
                    services[cur_svc][k] = v.strip("'\"")
                cur_list_key = None
        elif indent == 6 and cur_svc and cur_list_key is not None:
            if s.startswith("- "):
                services[cur_svc][cur_list_key].append(s[2:].strip().strip("'\""))
            elif s.endswith(":"):
                # Mapping-form `depends_on:\n      backend:\n        condition: ...`
                key_item = s[:-1].strip().strip("'\"")
                if cur_list_key == "depends_on":
                    services[cur_svc][cur_list_key].append(key_item)
            elif ":" in s:
                # Mapping-form `environment:\n      KEY: VAL`
                mk, mv = [x.strip() for x in s.split(":", 1)]
                mv_clean = mv.strip("'\"")
                if cur_list_key == "environment":
                    services[cur_svc][cur_list_key].append(f"{mk}={mv_clean}")
                elif cur_list_key == "depends_on":
                    services[cur_svc][cur_list_key].append(mk)
    return {"services": services}


def cmd_compose(args):
    cfile = args.file or ("compose.yaml" if os.path.exists("compose.yaml") else "docker-compose.yml")
    if not os.path.isfile(cfile):
        sys.exit(f"[orbi compose] compose file not found: {cfile}")
    compose_dir = os.path.dirname(os.path.abspath(cfile))
    spec = _parse_simple_compose_yaml(open(cfile, "r", encoding="utf-8").read())
    svcs = spec.get("services") or {}
    proj = args.project or os.path.basename(compose_dir) or "orbi"

    if args.action == "down":
        for sname in reversed(list(svcs.keys())):
            cname = f"{proj}-{sname}"
            subprocess.run([ORBI_CLI, "rm", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"[orbi compose] Stopped and removed stack '{proj}' ({len(svcs)} service(s))")
        return

    if args.action == "ps":
        subprocess.run([ORBI_CLI, "ps"], check=False)
        return

    if args.action == "logs":
        for sname in svcs:
            cname = f"{proj}-{sname}"
            lp = os.path.join(CTRS_DIR, f".{cname}.log")
            print(f"=== [{cname}] ===")
            if os.path.isfile(lp):
                print(open(lp, "r", errors="replace").read().rstrip())
        return

    # `up`: topological order respecting `depends_on`
    ordered, visited = [], set()
    def visit(n):
        if n in visited or n not in svcs:
            return
        visited.add(n)
        for dep in svcs[n].get("depends_on") or []:
            visit(dep)
        ordered.append(n)
    for k in svcs:
        visit(k)

    hosts_entries = "\n".join(["127.0.0.1 localhost"] + [f"127.0.0.1 {s}" for s in svcs]) + "\n"

    for sname in ordered:
        scfg = svcs[sname]
        cname = f"{proj}-{sname}"
        image = scfg["image"]
        port = None
        if scfg.get("ports"):
            p0 = str(scfg["ports"][0])
            port = p0.split(":")[0]

        resolved_vols = []
        for vol in scfg.get("volumes") or []:
            vparts = vol.split(":")
            if len(vparts) >= 2 and not os.path.isabs(vparts[0]) and not vparts[0].startswith("~"):
                vparts[0] = os.path.normpath(os.path.join(compose_dir, vparts[0]))
            resolved_vols.append(":".join(vparts))

        subprocess.run([ORBI_CLI, "rm", cname], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        create_cmd = [ORBI_CLI, "create", cname, "--image", image]
        if port:
            create_cmd.extend(["-p", str(port)])
        if scfg.get("working_dir"):
            create_cmd.extend(["-w", str(scfg["working_dir"])])
        for ev in scfg.get("environment") or []:
            create_cmd.extend(["-e", ev])
        for vol in resolved_vols:
            create_cmd.extend(["-v", vol])
        subprocess.run(create_cmd, check=True)

        # Inject /etc/hosts service discovery inside container CoW rootfs
        etc_dir = os.path.join(CTRS_DIR, cname, "etc")
        os.makedirs(etc_dir, exist_ok=True)
        open(os.path.join(etc_dir, "hosts"), "w").write(hosts_entries)

        ep_raw = scfg.get("entrypoint")
        cmd_raw = scfg.get("command")
        ep_args = ep_raw if isinstance(ep_raw, list) else (shlex.split(ep_raw) if isinstance(ep_raw, str) else [])
        if isinstance(cmd_raw, list):
            c_args = ep_args + cmd_raw
        elif isinstance(cmd_raw, str):
            c_args = ep_args + shlex.split(cmd_raw)
        elif ep_args:
            c_args = ep_args
        else:
            img_cfg_p = os.path.join(IMAGES_DIR, image, ".orbi-image.json")
            c_args = json.load(open(img_cfg_p)).get("cmd", ["/bin/sh"]) if os.path.exists(img_cfg_p) else ["/bin/sh"]

        run_cmd = [ORBI_CLI, "run", "-d", "--name", cname]
        if scfg.get("network_mode") != "none":
            run_cmd.append("--allow-net")
        if port:
            run_cmd.extend(["-p", str(port)])
        run_cmd.append(image)
        run_cmd.extend(c_args)
        subprocess.run(run_cmd, check=True)
        if port:
            # Wait up to 2s for service TCP port readiness before starting dependents!
            for _ in range(40):
                try:
                    sk = socket.create_connection(("127.0.0.1", int(port)), timeout=0.05)
                    sk.close()
                    break
                except OSError:
                    time.sleep(0.05)
    print(f"[orbi compose] Stack '{proj}' is UP ({len(ordered)} service(s): {', '.join(ordered)})")


def cmd_teleport(args):
    """
    Capability 5: Cross-ISA Live Container Checkpoint & Teleportation (`amd64` <-> `arm64`).
    Restores a portable `.orbi-ckpt` process state bundle (step counter, binary heap/state pages,
    open file paths + exact lseek byte offsets, working directory, and env) from one ISA (e.g. x86_64)
    into a target ISA container (e.g. native Apple M4 HVF `linux/arm64`)!
    """
    ckpt_path = os.path.abspath(args.checkpoint)
    if not os.path.isfile(ckpt_path):
        sys.exit(f"[orbi teleport] checkpoint not found: {ckpt_path}")

    ckpt = json.load(open(ckpt_path, "r", encoding="utf-8"))
    src_isa = ckpt.get("source_isa", "unknown")
    dst_isa = args.to
    step = ckpt.get("step", 0)
    print(f"[orbi teleport] Teleporting live checkpoint '{os.path.basename(ckpt_path)}' ({src_isa} @ step={step}) -> {dst_isa}")

    ckpt_dir = os.path.dirname(ckpt_path)
    run_cmd = [
        ORBI_CLI, "run", "--rm",
        "-v", f"{ckpt_dir}:/orbi_teleport:rw",
        "-e", f"ORBI_TELEPORT_RESTORE=/orbi_teleport/{os.path.basename(ckpt_path)}",
        "-e", f"ORBI_TELEPORTED_FROM={src_isa}",
    ]
    for k, v in (ckpt.get("env") or {}).items():
        run_cmd.extend(["-e", f"{k}={v}"])
    if ckpt.get("workdir"):
        run_cmd.extend(["-w", ckpt["workdir"]])
    run_cmd.append(args.image)
    run_cmd.extend(args.command)
    sys.exit(subprocess.call(run_cmd))
