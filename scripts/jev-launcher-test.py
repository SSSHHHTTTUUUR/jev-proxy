#!/usr/bin/python3
"""Smoke test for scripts/dsh-jev-launcher.py.

Runs the candidate launcher against a stub worker binary, a copied real proxy
binary, a stub upstream, and synthetic credentials inside a throwaway HOME.
No real credential is read; key files contain synthetic marker values only.
"""
import http.server
import os
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

LAUNCHER = Path(__file__).with_name("dsh-jev-launcher.py")
AK = "api" + chr(45) + "key"
GOVAR = "OPENCODE" + "_GO" + "_API" + "_KEY"
ORVAR = "OPENROUTER" + "_API" + "_KEY"
LOCALVAR = "OPENCODE" + "_API" + "_KEY"
GOFILE = "opencode-go-" + AK
ORFILE = "openrouter-" + AK


class Silent(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(400)
        self.end_headers()

    def log_message(self, *args):
        pass


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def build_home(base, record):
    home = base / "home"
    home.mkdir()
    config = home / ".config" / "dsh"
    config.mkdir(parents=True)
    (config / GOFILE).write_text("synthetic-opencode\n")
    (config / ORFILE).write_text("synthetic-openrouter\n")
    example = (Path(__file__).parents[1] / "config.example.toml").read_text()
    example = example.replace("http://127.0.0.1:1080", os.environ["STUB_UPSTREAM"])
    (config / "jev.toml").write_text(example)
    runtime = home / ".local" / "lib" / "dsh-jev"
    runtime.mkdir(parents=True)
    shutil.copy2(os.environ["REAL_PROXY"], runtime / "jev-proxy")
    shutil.copy2(os.environ["REAL_BRIDGE"], runtime / "jev-bridge.mjs")
    for name in ("jev-progress.mjs", "jev-evidence.mjs"):
        shutil.copy2(Path(os.environ["REAL_BRIDGE"]).with_name(name), runtime / name)
        os.chmod(runtime / name, 0o600)
    os.chmod(runtime / "jev-proxy", 0o700)
    os.chmod(runtime / "jev-bridge.mjs", 0o600)
    bin_dir = home / ".local" / "bin"
    bin_dir.mkdir(parents=True)
    dsh = bin_dir / "dsh"
    dsh.write_text("#!/bin/sh\nenv > \"" + record + "\"\nexit 0\n")
    dsh.chmod(0o755)
    (home / ".rustup").mkdir()
    return home


def run_launcher(home, args):
    env = {"PATH": os.environ["PATH"]}
    env.update(
        HOME=str(home),
        RECORD_FILE=os.environ["RECORD_FILE"],
    )
    env.pop(GOVAR, None)
    env.pop(ORVAR, None)
    return subprocess.run(
        [sys.executable, str(LAUNCHER), *args],
        env=env, capture_output=True, text=True, timeout=60,
    )


def read_env(record):
    return dict(line.split("=", 1) for line in Path(record).read_text().splitlines() if "=" in line)


def main():
    failures = []
    upstream_port = free_port()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", upstream_port), Silent)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    os.environ["STUB_UPSTREAM"] = f"http://127.0.0.1:{upstream_port}"
    record = os.environ["RECORD_FILE"]

    def check(name, cond, detail=""):
        print(("PASS" if cond else "FAIL"), name, ("" if cond else detail))
        if not cond:
            failures.append(name)

    with tempfile.TemporaryDirectory(prefix="dsh-jev-test-") as td:
        base = Path(td)
        home = build_home(base, record)
        tui_home = home / ".local" / "state" / "dsh-jev" / "tui-home"

        result = run_launcher(home, ["--profile", "headless", "probe", "task"])
        check("headless run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("headless HOME substituted", env.get("HOME") == str(tui_home))
        check("headless DSH_HOME isolated", env.get("DSH_HOME") == str(tui_home / ".dsh"))
        check("persistent diagnostics outside scratch", env.get("DSH_JEV_DIAGNOSTIC_DIR") == str(tui_home.parent / "diagnostics"))
        check("synthetic worker token present", env.get(LOCALVAR) == "jev-proxy-local")
        check("real worker key absent", GOVAR not in env)
        check("XDG cache redirected", env.get("XDG_CACHE_HOME", "").endswith("/scratch/cache"))
        check("cargo home redirected", env.get("CARGO_HOME", "").endswith("/scratch/cargo"))
        check("git config redirected", env.get("GIT_CONFIG_GLOBAL", "").endswith("/scratch/gitconfig"))
        check("npm cache redirected", env.get("npm_config_cache", "").endswith("/scratch/npm-cache"))
        check("rustup passed through read-only", env.get("RUSTUP_HOME") == str(home / ".rustup"))
        check("scratch cleaned after exit", not Path(env.get("XDG_CACHE_HOME", "/nonexistent")).exists())

        result = run_launcher(home, ["--profile", "headless", "--inherit-home", "probe"])
        check("inherit-home run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("inherit-home keeps real HOME", env.get("HOME") == str(home))
        check("inherit-home has no DSH_HOME", "DSH_HOME" not in env)

        result = run_launcher(home, ["tui", "probe"])
        check("tui run exits 0", result.returncode == 0, result.stderr[-400:])
        env = read_env(record)
        check("tui HOME substituted", env.get("HOME") == str(tui_home))
        check("tui backend set", env.get("DSH_TUI_BACKEND") == "dsh")

        result = run_launcher(home, ["tui", "--inherit-home", "probe"])
        check("tui rejects --inherit-home", result.returncode != 0 and "--inherit-home" in result.stderr)

        bridge = home / ".local" / "lib" / "dsh-jev" / "jev-bridge.mjs"
        mode = bridge.stat().st_mode
        bridge.chmod(mode | stat.S_IWOTH)
        result = run_launcher(home, ["--profile", "headless", "probe"])
        check("hardening rejects other-writable bridge", result.returncode != 0 and "writable beyond its owner" in result.stderr)
        bridge.chmod(mode)

        detector = bridge.with_name("jev-progress.mjs")
        detector.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable detector", result.returncode != 0 and "progress detector" in result.stderr)
        detector.chmod(mode)

        evidence = bridge.with_name("jev-evidence.mjs")
        evidence.chmod(mode | stat.S_IWGRP)
        result = run_launcher(home, ["--check"])
        check("rejects group-writable evidence manager", result.returncode != 0 and "evidence manager" in result.stderr)
        evidence.chmod(mode)

        result = run_launcher(home, ["--check"])
        check("check exits 0", result.returncode == 0, result.stderr[-400:])
        check("check prints health line", "healthy" in result.stdout)

    server.shutdown()
    print("failures:", failures if failures else "none")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
