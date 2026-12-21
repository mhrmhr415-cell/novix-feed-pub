#!/usr/bin/env python3
"""Novix node probe.

For every node in nodes.json: start a local proxy engine with a SOCKS5 inbound,
open a SOCKS5 connection by hand, ask for http://connectivitycheck.gstatic.com/generate_204
and treat a 204 inside the time budget as alive. Anything else is verified: false.

Engines: sing-box for nodes that ship a `singbox_outbound` (and for hysteria2/tuic),
xray for plain vless/REALITY nodes without one. Stdlib only.
"""
import argparse
import datetime
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

TARGET_HOST = "connectivitycheck.gstatic.com"
TARGET_PORT = 80
TARGET_PATH = "/generate_204"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def engine_for(node):
    proto = str(node.get("protocol") or "").lower()
    if proto.startswith("hysteria2") or proto.startswith("hy2") or proto.startswith("tuic"):
        return "sing-box"
    if node.get("singbox_outbound"):
        return "sing-box"
    if "vless" in proto or "vmess" in proto or "trojan" in proto:
        return "xray"
    return "sing-box"


def singbox_config(node, port):
    ob = json.loads(json.dumps(node["singbox_outbound"]))
    ob["tag"] = "proxy"
    return {
        "log": {"level": "error"},
        "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
        "outbounds": [ob],
        "route": {"rules": [{"inbound": ["in"], "outbound": "proxy"}], "final": "proxy"},
    }


def xray_config(node, port):
    reality = node.get("reality") or {}
    stream = {
        "network": node.get("transport") or node.get("network") or "tcp",
        "security": "reality",
        "realitySettings": {
            "serverName": node.get("sni") or "",
            "fingerprint": node.get("fingerprint") or "chrome",
            "publicKey": reality.get("public-key") or "",
            "shortId": reality.get("short-id") or "",
        },
    }
    user = {"id": node.get("uuid") or "", "encryption": "none"}
    if node.get("flow"):
        user["flow"] = node["flow"]
    return {
        "log": {"loglevel": "error"},
        "inbounds": [{"port": port, "listen": "127.0.0.1", "protocol": "socks", "settings": {"udp": False}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": node["server"], "port": int(node["port"]), "users": [user]}]},
            "streamSettings": stream,
        }],
    }


def start_engine(engine, cfg, workdir):
    cfg_path = os.path.join(workdir, "config.json")
    with open(cfg_path, "w") as fh:
        json.dump(cfg, fh)
    binary = os.environ.get("SINGBOX_BIN" if engine == "sing-box" else "XRAY_BIN", engine)
    proc = subprocess.Popen([binary, "run", "-c", cfg_path],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return proc


def wait_port(port, deadline):
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.4):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def socks_204(port, budget):
    """SOCKS5 handshake + GET generate_204. Returns (ok, latency_ms, detail)."""
    t0 = time.time()
    deadline = t0 + budget
    sock = None
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=max(1.0, budget))
        sock.settimeout(max(1.0, budget))
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            return False, None, "socks greeting refused"
        host = TARGET_HOST.encode()
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(host)]) + host + TARGET_PORT.to_bytes(2, "big"))
        rep = sock.recv(4)
        if len(rep) < 4 or rep[1] != 0:
            return False, None, "socks connect refused rc=%s" % (rep[1] if len(rep) > 1 else "?")
        atyp = rep[3]
        if atyp == 1:
            sock.recv(4)
        elif atyp == 3:
            n = sock.recv(1)
            sock.recv(n[0] if n else 0)
        elif atyp == 4:
            sock.recv(16)
        sock.recv(2)
        req = ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (TARGET_PATH, TARGET_HOST)).encode()
        sock.sendall(req)
        buf = b""
        while b"\r\n" not in buf and len(buf) < 256 and time.time() < deadline:
            chunk = sock.recv(256)
            if not chunk:
                break
            buf += chunk
        latency = int((time.time() - t0) * 1000)
        line = buf.split(b"\r\n")[0].decode("latin-1") if buf else ""
        ok = " 204 " in line
        return ok, (latency if ok else None), (line or "no response")
    except Exception as exc:  # noqa: BLE001 - a probe failure is data, not a crash
        return False, None, type(exc).__name__
    finally:
        try:
            if sock is not None:
                sock.close()
        except Exception:
            pass


def probe_node(node, budget, startup):
    engine = engine_for(node)
    port = free_port()
    workdir = tempfile.mkdtemp(prefix="probe-")
    result = {
        "tag": node.get("tag") or node.get("profile_id") or node.get("server"),
        "server": node.get("server"),
        "port": node.get("port"),
        "protocol": node.get("protocol"),
        "region": node.get("region"),
        "engine": engine,
        "verified": False,
        "latency_ms": None,
        "error": None,
    }
    proc = None
    try:
        cfg = singbox_config(node, port) if engine == "sing-box" else xray_config(node, port)
        proc = start_engine(engine, cfg, workdir)
        if not wait_port(port, time.time() + startup):
            result["error"] = "engine did not open the socks port"
            return result
        ok, latency, detail = socks_204(port, budget)
        result["verified"] = ok
        result["latency_ms"] = latency
        if not ok:
            result["error"] = detail[:120]
    except Exception as exc:  # noqa: BLE001
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:100])
    finally:
        if proc is not None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
    return result


def load_nodes(path):
    with open(path) as fh:
        data = json.load(fh)
    if isinstance(data, list):
        return data
    for key in ("nodes", "servers", "data"):
        if isinstance(data.get(key), list):
            return data[key]
    raise SystemExit("no node array found in %s" % path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nodes", default="nodes.json")
    ap.add_argument("--out", default="working.json")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--budget", type=float, default=8.0, help="seconds allowed for the 204")
    ap.add_argument("--startup", type=float, default=5.0, help="seconds for the engine to listen")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    nodes = load_nodes(args.nodes)
    if args.limit:
        nodes = nodes[: args.limit]
    print("probing %d nodes with %d workers" % (len(nodes), args.workers), flush=True)

    results = []
    t0 = time.time()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(probe_node, n, args.budget, args.startup): n for n in nodes}
        for done, fut in enumerate(as_completed(futures), 1):
            res = fut.result()
            results.append(res)
            print("[%d/%d] %s %s %s" % (
                done, len(nodes), res["tag"], "OK" if res["verified"] else "FAIL",
                (str(res["latency_ms"]) + "ms") if res["verified"] else (res["error"] or "")), flush=True)

    results.sort(key=lambda r: (not r["verified"], r["latency_ms"] or 10 ** 9))
    by_proto = {}
    for res in results:
        proto = res["protocol"] or "?"
        bucket = by_proto.setdefault(proto, {"total": 0, "alive": 0, "latencies": []})
        bucket["total"] += 1
        if res["verified"]:
            bucket["alive"] += 1
            bucket["latencies"].append(res["latency_ms"])
    summary = {}
    for proto, bucket in by_proto.items():
        lats = bucket["latencies"]
        summary[proto] = {
            "total": bucket["total"],
            "alive": bucket["alive"],
            "avg_latency_ms": int(sum(lats) / len(lats)) if lats else None,
        }
    out = {
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "source": args.nodes,
        "total": len(results),
        "alive": sum(1 for r in results if r["verified"]),
        "elapsed_s": round(time.time() - t0, 1),
        "by_protocol": summary,
        "nodes": results,
    }
    with open(args.out, "w") as fh:
        json.dump(out, fh, indent=1)
    print("alive %d/%d in %.1fs -> %s" % (out["alive"], out["total"], out["elapsed_s"], args.out))
    for proto, v in summary.items():
        print("protocol %s: %d/%d alive, avg %s ms" % (proto, v["alive"], v["total"], v["avg_latency_ms"]))
    dead = [r["tag"] for r in results if not r["verified"]]
    print("dead: " + (", ".join(dead) if dead else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
