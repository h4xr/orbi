#!/usr/bin/env python3
"""
Orbi Drop-In Docker Engine API Daemon (unix://./run/docker.sock)
Speaks Docker Engine REST API (v1.40 - v1.56+) directly over a Unix domain socket so
unmodified `docker` CLI, Testcontainers, and Compose tools drive Orbi's kernel-less
HVF (arm64), Blink+AOT (amd64/386), and Win32/Win64 runtimes with zero Linux VM.
"""
import http.server
import json
import os
import re
import shutil
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.parse
import uuid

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
IMAGES_DIR = os.path.join(STATE_DIR, "images")
CTRS_DIR = os.path.join(STATE_DIR, "containers")
DEFAULT_SOCK = os.path.join(STATE_DIR, "run", "docker.sock")


def _strip_api_prefix(path: str) -> str:
    return re.sub(r"^/v[0-9]+\.[0-9]+", "", path)


def _docker_mux_frame(stream_type: int, payload: bytes) -> bytes:
    """Docker multiplexed stream framing: [type(1), 0, 0, 0, size_be32(4)] + payload."""
    out = bytearray()
    off = 0
    while off < len(payload):
        chunk = payload[off : off + 32768]
        out.extend(struct.pack(">BxxxI", stream_type, len(chunk)))
        out.extend(chunk)
        off += len(chunk)
    return bytes(out)


class DaemonState:
    def __init__(self):
        self.lock = threading.Lock()
        self.containers = {}  # id -> dict

    def resolve(self, key: str):
        with self.lock:
            if key in self.containers:
                return self.containers[key]
            for cid, c in self.containers.items():
                if cid.startswith(key) or c["name"] == key or c["name"].lstrip("/") == key:
                    return c
        return None


STATE = DaemonState()


class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64


class DockerAPIHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        if os.environ.get("ORBI_DAEMON_DEBUG"):
            print(f"[daemon-http] {fmt % args}", flush=True)

    def _send_json(self, code: int, obj):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Api-Version", "1.45")
        self.send_header("Docker-Experimental", "false")
        self.send_header("Ostype", "linux")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _send_empty(self, code: int = 204):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.send_header("Api-Version", "1.45")
        self.end_headers()
        self.close_connection = True

    def _read_json(self):
        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            chunks = bytearray()
            while True:
                line = self.rfile.readline().strip()
                if not line:
                    break
                sz = int(line.split(b";")[0], 16)
                if sz == 0:
                    self.rfile.readline()
                    break
                chunks.extend(self.rfile.read(sz))
                self.rfile.readline()
            return json.loads(chunks.decode("utf-8")) if chunks else {}
        clen = int(self.headers.get("Content-Length", "0") or "0")
        if clen <= 0:
            return {}
        raw = self.rfile.read(clen)
        return json.loads(raw.decode("utf-8")) if raw else {}

    def do_HEAD(self):
        p = _strip_api_prefix(urllib.parse.urlsplit(self.path).path)
        if p == "/_ping":
            self.send_response(200)
            self.send_header("Api-Version", "1.45")
            self.send_header("Builder-Version", "2")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send_empty(200)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = _strip_api_prefix(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/_ping":
            body = b"OK"
            self.send_response(200)
            self.send_header("Api-Version", "1.45")
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if path == "/version":
            self._send_json(200, {
                "Platform": {"Name": "Orbi HVF+AOT Non-VM Engine"},
                "Version": "2.0.0-orbi",
                "ApiVersion": "1.56",
                "MinAPIVersion": "1.24",
                "GitCommit": "orbi-sota",
                "GoVersion": "native-c-arm64",
                "Os": "linux",
                "Arch": "arm64",
                "KernelVersion": "6.6.0-orbi-hvf-xnu",
            })
            return

        if path == "/info":
            imgs = [d for d in os.listdir(IMAGES_DIR) if os.path.isdir(os.path.join(IMAGES_DIR, d)) and not d.startswith(".")] if os.path.isdir(IMAGES_DIR) else []
            self._send_json(200, {
                "ID": "orbi-apple-silicon",
                "Containers": len(STATE.containers),
                "ContainersRunning": sum(1 for c in STATE.containers.values() if c["running"]),
                "Images": len(imgs),
                "Driver": "apfs-clonefile-cow",
                "OperatingSystem": "Orbi Kernel-Less Process Ring (macOS Apple Silicon)",
                "OSType": "linux",
                "Architecture": "aarch64",
                "NCPU": os.cpu_count() or 10,
                "MemTotal": 17179869184,
                "Name": socket.gethostname(),
                "ServerVersion": "2.0.0-orbi",
            })
            return

        if path == "/images/json":
            out = []
            if os.path.isdir(IMAGES_DIR):
                for idx, name in enumerate(sorted(os.listdir(IMAGES_DIR))):
                    full = os.path.join(IMAGES_DIR, name)
                    if not os.path.isdir(full) or name.startswith("."):
                        continue
                    st = os.stat(full)
                    out.append({
                        "Id": f"sha256:{uuid.uuid5(uuid.NAMESPACE_DNS, name).hex * 2}",
                        "ParentId": "",
                        "RepoTags": [f"{name}:latest"],
                        "RepoDigests": [],
                        "Created": int(st.st_mtime),
                        "Size": 16 * 1024 * 1024,
                        "SharedSize": -1,
                        "Labels": {"orbi.rootfs": full},
                        "Containers": 0,
                    })
            self._send_json(200, out)
            return

        if path == "/containers/json":
            show_all = qs.get("all", ["0"])[0] in ("1", "true", "True")
            out = []
            # Include both native orbi CLI containers and daemon-created containers
            if os.path.isdir(CTRS_DIR):
                for fn in sorted(os.listdir(CTRS_DIR)):
                    if not (fn.startswith(".") and fn.endswith(".json") and not fn.endswith(".pgids.json")):
                        continue
                    try:
                        m = json.load(open(os.path.join(CTRS_DIR, fn)))
                    except Exception:
                        continue
                    pid = m.get("pid")
                    alive = False
                    if pid:
                        try:
                            os.kill(int(pid), 0)
                            alive = True
                        except OSError:
                            pass
                    if not show_all and not alive:
                        continue
                    cid = uuid.uuid5(uuid.NAMESPACE_DNS, m["name"]).hex * 2
                    out.append({
                        "Id": cid,
                        "Names": ["/" + m["name"]],
                        "Image": m["image"],
                        "ImageID": f"sha256:{uuid.uuid5(uuid.NAMESPACE_DNS, m['image']).hex * 2}",
                        "Command": m.get("cmd") or "/bin/sh",
                        "Created": int(time.time()),
                        "Ports": [{"IP": "127.0.0.1", "PrivatePort": int(m["port"]), "PublicPort": int(m["port"]), "Type": "tcp"}] if m.get("port") else [],
                        "State": "running" if alive else "exited",
                        "Status": f"Up (Host PID {pid}, Seatbelt)" if alive else "Exited",
                    })
            with STATE.lock:
                for cid, c in STATE.containers.items():
                    if not show_all and not c["running"]:
                        continue
                    out.append({
                        "Id": cid,
                        "Names": ["/" + c["name"]],
                        "Image": c["image"],
                        "ImageID": f"sha256:{uuid.uuid5(uuid.NAMESPACE_DNS, c['image']).hex * 2}",
                        "Command": " ".join(c["cmd"]),
                        "Created": c["created"],
                        "Ports": [],
                        "State": "running" if c["running"] else "exited",
                        "Status": "Up" if c["running"] else f"Exited ({c['exit_code']})",
                    })
            self._send_json(200, out)
            return

        m_insp = re.match(r"^/containers/([^/]+)/json$", path)
        if m_insp:
            c = STATE.resolve(m_insp.group(1))
            if not c:
                self._send_json(404, {"message": "No such container"})
                return
            self._send_json(200, {
                "Id": c["id"],
                "Created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(c["created"])),
                "Path": c["cmd"][0] if c["cmd"] else "",
                "Args": c["cmd"][1:] if c["cmd"] else [],
                "State": {
                    "Status": "running" if c["running"] else "exited",
                    "Running": c["running"],
                    "Paused": False,
                    "Restarting": False,
                    "OOMKilled": False,
                    "Dead": False,
                    "Pid": c["pid"] or 0,
                    "ExitCode": c["exit_code"],
                },
                "Image": c["image"],
                "Name": "/" + c["name"],
                "Config": {"Tty": False, "Image": c["image"], "Cmd": c["cmd"]},
                "HostConfig": {"AutoRemove": c["auto_remove"]},
            })
            return

        m_logs = re.match(r"^/containers/([^/]+)/logs$", path)
        if m_logs:
            c = STATE.resolve(m_logs.group(1))
            if not c:
                self._send_json(404, {"message": "No such container"})
                return
            follow = qs.get("follow", ["0"])[0] in ("1", "true", "True")
            if follow and c["done_ev"]:
                c["done_ev"].wait(timeout=30.0)
            out_bytes = b""
            if os.path.exists(c["stdout_path"]):
                out_bytes += _docker_mux_frame(1, open(c["stdout_path"], "rb").read())
            if os.path.exists(c["stderr_path"]):
                out_bytes += _docker_mux_frame(2, open(c["stderr_path"], "rb").read())
            self.send_response(200)
            self.send_header("Content-Type", "application/vnd.docker.raw-stream")
            self.send_header("Content-Length", str(len(out_bytes)))
            self.end_headers()
            self.wfile.write(out_bytes)
            return

        self._send_json(404, {"message": f"endpoint not found: {path}"})

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = _strip_api_prefix(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/images/create":
            from_img = qs.get("fromImage", [""])[0]
            tag = qs.get("tag", ["latest"])[0]
            plat = qs.get("platform", ["linux/arm64"])[0]
            ref = f"{from_img}:{tag}" if tag and ":" not in from_img else from_img
            local_name = from_img.split("/")[-1].split(":")[0]
            if not os.path.isdir(os.path.join(IMAGES_DIR, local_name)):
                subprocess.run([ORBI_CLI, "pull", "--platform", plat, ref, local_name], check=False)
            msg = json.dumps({"status": f"Status: Downloaded newer image for {ref} into Orbi ({local_name})"}).encode() + b"\n"
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(msg)))
            self.end_headers()
            self.wfile.write(msg)
            return

        if path == "/containers/create":
            body = self._read_json()
            image = (body.get("Image") or "").split(":")[0]
            if not os.path.isdir(os.path.join(IMAGES_DIR, image)):
                # Check architecture-suffixed image (e.g. redis -> redis-arm64)
                if os.path.isdir(os.path.join(IMAGES_DIR, f"{image}-arm64")):
                    image = f"{image}-arm64"
                elif os.path.isdir(os.path.join(IMAGES_DIR, f"{image}-amd64")):
                    image = f"{image}-amd64"
                else:
                    self._send_json(404, {"message": f"No such image: {body.get('Image')}"})
                    return

            cid = uuid.uuid4().hex + uuid.uuid4().hex
            cname = (qs.get("name", [None])[0]) or f"mb-{cid[:12]}"
            cmd = []
            if body.get("Entrypoint"):
                ep = body["Entrypoint"]
                cmd.extend(ep if isinstance(ep, list) else [ep])
            if body.get("Cmd"):
                cm = body["Cmd"]
                cmd.extend(cm if isinstance(cm, list) else [cm])
            if not cmd:
                cmd = ["/bin/sh"]

            hcfg = body.get("HostConfig") or {}
            binds = hcfg.get("Binds") or []
            auto_rm = bool(hcfg.get("AutoRemove", False))
            env_list = body.get("Env") or []

            os.makedirs(os.path.join(ROOT, "run", "logs"), exist_ok=True)
            c_rec = {
                "id": cid,
                "name": cname,
                "image": image,
                "cmd": cmd,
                "binds": binds,
                "env": env_list,
                "workdir": body.get("WorkingDir") or None,
                "auto_remove": auto_rm,
                "created": int(time.time()),
                "running": False,
                "pid": None,
                "exit_code": 0,
                "done_ev": threading.Event(),
                "stdout_path": os.path.join(ROOT, "run", "logs", f"{cid}.out"),
                "stderr_path": os.path.join(ROOT, "run", "logs", f"{cid}.err"),
            }
            with STATE.lock:
                STATE.containers[cid] = c_rec
            self._send_json(201, {"Id": cid, "Warnings": []})
            return

        m_attach = re.match(r"^/containers/([^/]+)/attach$", path)
        if m_attach:
            c = STATE.resolve(m_attach.group(1))
            if not c:
                self._send_json(404, {"message": "No such container"})
                return
            if (self.headers.get("Upgrade") or "").lower() == "tcp":
                self.request.sendall(
                    b"HTTP/1.1 101 UPGRADED\r\n"
                    b"Content-Type: application/vnd.docker.multiplexed-stream\r\n"
                    b"Connection: Upgrade\r\n"
                    b"Upgrade: tcp\r\n\r\n"
                )
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.docker.multiplexed-stream")
                self.end_headers()
            c["done_ev"].wait(timeout=60.0)
            out_b = b""
            if os.path.exists(c["stdout_path"]):
                out_b += _docker_mux_frame(1, open(c["stdout_path"], "rb").read())
            if os.path.exists(c["stderr_path"]):
                out_b += _docker_mux_frame(2, open(c["stderr_path"], "rb").read())
            try:
                if out_b:
                    self.request.sendall(out_b)
                self.request.shutdown(socket.SHUT_WR)
            except Exception:
                pass
            self.close_connection = True
            return

        m_start = re.match(r"^/containers/([^/]+)/start$", path)
        if m_start:
            c = STATE.resolve(m_start.group(1))
            if not c:
                self._send_json(404, {"message": "No such container"})
                return

            cli_args = [ORBI_CLI, "run", "--rm", "--name", c["name"]]
            for e in c["env"]:
                cli_args.extend(["-e", e])
            for b in c["binds"]:
                cli_args.extend(["-v", b])
            if c["workdir"]:
                cli_args.extend(["-w", c["workdir"]])
            cli_args.append(c["image"])
            cli_args.extend(c["cmd"])

            fout = open(c["stdout_path"], "wb")
            ferr = open(c["stderr_path"], "wb")
            proc = subprocess.Popen(cli_args, stdout=fout, stderr=ferr)
            c["pid"] = proc.pid
            c["running"] = True

            def _waiter():
                rc = proc.wait()
                fout.close()
                ferr.close()
                c["exit_code"] = rc
                c["running"] = False
                c["done_ev"].set()

            threading.Thread(target=_waiter, daemon=True).start()
            self._send_empty(204)
            return

        m_wait = re.match(r"^/containers/([^/]+)/wait$", path)
        if m_wait:
            c = STATE.resolve(m_wait.group(1))
            if not c:
                self._send_json(404, {"message": "No such container"})
                return
            # Flush 200 OK chunked headers immediately so Moby ContainerWait unblocks ContainerStart!
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.send_header("Api-Version", "1.45")
            self.end_headers()
            self.wfile.flush()

            c["done_ev"].wait(timeout=120.0)
            code = c["exit_code"]
            if c["auto_remove"]:
                def _delayed_cleanup(cid_rm, o_p, e_p):
                    time.sleep(0.5)
                    with STATE.lock:
                        STATE.containers.pop(cid_rm, None)
                    for fp in (o_p, e_p):
                        if os.path.exists(fp):
                            try:
                                os.remove(fp)
                            except OSError:
                                pass
                threading.Thread(target=_delayed_cleanup, args=(c["id"], c["stdout_path"], c["stderr_path"]), daemon=True).start()
            payload = json.dumps({"StatusCode": code}).encode("utf-8") + b"\n"
            self.wfile.write(f"{len(payload):x}\r\n".encode("ascii") + payload + b"\r\n0\r\n\r\n")
            self.wfile.flush()
            self.close_connection = True
            return

        m_stop = re.match(r"^/containers/([^/]+)/(stop|kill)$", path)
        if m_stop:
            c = STATE.resolve(m_stop.group(1))
            if c and c["pid"]:
                subprocess.run([ORBI_CLI, "stop", c["name"]], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self._send_empty(204)
            return

        self._send_json(404, {"message": f"POST endpoint not found: {path}"})

    def do_DELETE(self):
        path = _strip_api_prefix(urllib.parse.urlsplit(self.path).path)
        m_rm = re.match(r"^/containers/([^/]+)$", path)
        if m_rm:
            c = STATE.resolve(m_rm.group(1))
            if c:
                for fp in (c["stdout_path"], c["stderr_path"]):
                    if os.path.exists(fp):
                        os.remove(fp)
                with STATE.lock:
                    STATE.containers.pop(c["id"], None)
            self._send_empty(204)
            return
        self._send_empty(204)


def main():
    sock_path = sys.argv[1] if len(sys.argv) > 1 else DEFAULT_SOCK
    os.makedirs(os.path.dirname(sock_path), exist_ok=True)
    if os.path.exists(sock_path):
        os.unlink(sock_path)

    srv = UnixHTTPServer(sock_path, DockerAPIHandler)
    os.chmod(sock_path, 0o660)

    def _shutdown(*_a):
        try:
            if os.path.exists(sock_path):
                os.unlink(sock_path)
        except OSError:
            pass
        os._exit(0)

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)
    print(f"[orbi-daemon] Listening on unix://{sock_path} (Docker Engine REST API v1.56)", flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
