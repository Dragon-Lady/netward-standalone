"""Run with a fresh environment's Python after installing the built wheel."""

import http.client
import importlib.resources as resources
import json
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time


def smoke(root):
    resource = resources.files("netward").joinpath("data/example_honeypot_config.json")
    config = json.loads(resource.read_bytes())
    with socket.socket() as reserve:
        reserve.bind(("127.0.0.1", 0))
        port = reserve.getsockname()[1]
    config["listen_address"] = f"127.0.0.1:{port}"
    binary = Path(sys.executable).with_name("netward")
    cmd = [binary, "--config", "check.json"]
    cfg = root / "check.json"
    cfg.write_text(json.dumps(dict(config, mode="proxy")))
    invalid = subprocess.run(cmd, cwd=root, capture_output=True, timeout=5)
    assert invalid.returncode and b"upstream_target" in invalid.stderr
    print("Proxy without upstream rejected")
    cfg.write_text(json.dumps(config))
    paths = ["/.env", "/wp-login.php", "/ordinary"]
    proc = subprocess.Popen(cmd, cwd=root)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("listener stopped early")
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            try:
                conn.connect()
                conn.close()
                break
            except ConnectionRefusedError:
                time.sleep(0.05)
        else:
            raise TimeoutError("server did not start")
        bodies = []
        for path in paths:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3)
            conn.request("GET", path)
            reply = conn.getresponse()
            assert reply.status == 200
            bodies.append(reply.read())
            conn.close()
        assert all(bodies) and len(set(bodies)) == 3
        assert b"<form" in bodies[1] and b"It works" in bodies[2]
    finally:
        proc.terminate()
        try:
            code = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise
    assert code == 0
    report = [binary.with_name("netward-cli"), "--db", config["storage_path"], "report"]
    local = subprocess.run(report + ["--format", "json"], cwd=root, capture_output=True,
                           check=True, timeout=5)
    assert json.loads(local.stdout)["listener_mode"] == "honeypot"
    cfg.write_text(json.dumps({"node_id": "proxy", "listen_address": "127.0.0.1:8080",
                               "upstream_target": "http://127.0.0.1:9",
                               "storage_path": config["storage_path"], "alert_channels": ["stdout"]}))
    denied = subprocess.run(report + ["--send", "--config", cfg], cwd=root,
                            capture_output=True, timeout=5)
    assert denied.returncode and not denied.stdout and b"marked by a proxy listener" in denied.stderr
    print("Local report readable, proxy-config delivery denied")
    hits = [json.loads(line) for line in (root / config["honeypot_log_path"]).read_text().splitlines()]
    with sqlite3.connect(root / config["storage_path"]) as conn:
        rows = conn.execute("SELECT request_json, pattern_id, upstream_passed FROM probes ORDER BY rowid").fetchall()
    assert len(hits) == len(rows) == 3
    for path, expected, event, row in zip(paths, ["env_file_probe", "wordpress_admin_probe", None], hits, rows):
        assert path == event["path"] == json.loads(row[0])["path"]
        assert event["status"] == 200 and event["pattern_id"] == row[1] == expected
        assert event["outcome"] == ("matched" if expected else "unmatched") and row[2] == 0
        print(path, event["status"], event["outcome"], event["pattern_id"], "SQLite", row[1], "upstream", row[2])
    print("SIGTERM exit", code)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        smoke(Path(directory))
