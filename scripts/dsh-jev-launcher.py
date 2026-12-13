#!/usr/bin/python3
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import time
import urllib.request

HOME = Path.home()
RUNTIME = HOME / ".local/lib/dsh-jev"
CONFIG = HOME / ".config/dsh"
DSH = HOME / ".local/bin/dsh"
TUI_HOME = HOME / ".local/state/dsh-jev/tui-home"
USAGE = "Usage: dsh-jev tui [arguments] | dsh-jev [--profile headless] [--inherit-home] [--check | task]"
PROXY_NAMES = {"http_proxy", "https_proxy", "all_proxy", "no_proxy"}
KEYS = {
    "OPENCODE_GO_API_KEY": "opencode-go-api-key",
    "OPENROUTER_API_KEY": "openrouter-api-key",
}


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def loader_path():
    """Use the host loader when the binary was built for a foreign sysroot."""
    for candidate in ("/lib64/ld-linux-x86-64.so.2",
                      "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                      "/usr/lib64/ld-linux-x86-64.so.2"):
        if Path(candidate).is_file():
            return candidate
    return None


def endpoint(process, port_file, log):
    local = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        if process.poll() is not None:
            log.seek(0)
            raise RuntimeError(log.read().strip() or "jev-proxy exited before startup")
        if port_file.is_file():
            address = port_file.read_text().strip()
            host, _, port = address.rpartition(":")
            if host == "127.0.0.1" and port.isdecimal():
                base_url = f"http://{address}"
                try:
                    with local.open(f"{base_url}/health", timeout=0.25):
                        return base_url
                except OSError:
                    pass
        time.sleep(0.1)
    raise RuntimeError("jev-proxy did not become ready")


def overlay(base_url, token, profile):
    compaction = {
        "auto": True, "thresholdRatio": 0.17, "retainTokens": 40000,
        "maxTokens": 16384,
    }
    patches = [
        {"id": "llm-pi-ai", "config": {"providers": {
            "opencode-go": {"baseURL": base_url, "apiKeyEnv": "OPENCODE_API_KEY"}
        }}},
        {"id": "agent-default-model", "config": {
            "provider": "opencode-go", "model": "deepseek-v4.1-flash",
            "reasoningEffort": "high",
        }},
        {"insert": [{
            "id": "jev-bridge", "name": (RUNTIME / "jev-bridge.mjs").as_uri(),
            "config": {"baseURL": base_url, "controlToken": token},
        }]},
    ]

    if profile == "dsh-tui":
        patches.append({"insert": [
            {
                "id": f"jev-compaction-{preset}",
                "name": "@deepseek-harness-tui/dsh-tui/preset-patch",
                "config": {"preset": preset, "config": {"compaction-basic": compaction}},
            }
            for preset in ("standard", "ptc", "cordis", "liangshen")
        ]})
        patches.append({"id": "dsh-tui", "config": {
            "provider": "opencode-go", "model": "deepseek-v4.1-flash",
            "backend": "dsh", "fullscreen": True, "terminalImages": True,
            "effort": "high",
        }})
    else:
        patches.append({"id": "compaction-basic", "config": compaction})
    return patches


def main(args):
    profile = "headless"
    if args[:2] in (["--profile", "tui"], ["--profile", "dsh-tui"]):
        profile, args = "dsh-tui", args[2:]
    elif args[:1] == ["tui"]:
        profile, args = "dsh-tui", args[1:]
    elif args[:2] == ["--profile", "headless"]:
        args = args[2:]
    elif args[:1] == ["headless"]:
        args = args[1:]
    if args[:1] in (["--help"], ["-h"]):
        print(USAGE, flush=True)
        if profile == "headless":
            return subprocess.call([DSH, "--profile", profile, "--help"])
        return 0
    if not args and profile == "headless":
        print(USAGE)
        return 0
    if any(arg == "--profile" or arg.startswith("--profile=") for arg in args):
        raise ValueError("select the profile at the start of the command")
    if "--dump-config" in args or "--dump-config-schema" in args:
        raise ValueError("use --check to verify Jev without exposing its control token")

    inherit_home = "--inherit-home" in args
    if inherit_home:
        if profile == "dsh-tui":
            raise ValueError("--inherit-home applies to the headless profile only")
        args = [arg for arg in args if arg != "--inherit-home"]
    for path, label in (
        (RUNTIME / "jev-proxy", "proxy binary"),
        (RUNTIME / "jev-bridge.mjs", "bridge"),
        (RUNTIME / "jev-progress.mjs", "progress detector"),
        (RUNTIME / "jev-evidence.mjs", "evidence manager"),
        (CONFIG / "jev.toml", "config"),
    ):
        if not path.is_file() or (path.stat().st_mode & 0o022):
            raise ValueError(f"dsh-jev: the {label} at {path} is missing or writable beyond its owner")
    dsh_home = TUI_HOME / ".dsh"
    if dsh_home.is_symlink() or (dsh_home.exists() and dsh_home.stat().st_mode & 0o022):
        raise ValueError("dsh-jev: the DSH home is a symlink or writable beyond its owner")

    proxy_env = {name: value for name, value in os.environ.items()
                 if name.lower() not in PROXY_NAMES}
    dsh_env = proxy_env.copy()
    for name in KEYS:
        dsh_env.pop(name, None)
        value = proxy_env.get(name) or (CONFIG / KEYS[name]).read_text().strip()
        if not value.strip():
            raise ValueError(f"{KEYS[name]} is empty")
        proxy_env[name] = value.strip()
    dsh_env.update(
        DSH_JEV_DIAGNOSTIC_DIR=str(TUI_HOME.parent / "diagnostics"),
        OPENCODE_API_KEY="jev-proxy-local",
        NO_PROXY="localhost,127.0.0.1,::1",
        no_proxy="localhost,127.0.0.1,::1",
    )

    isolate_home = profile == "dsh-tui" or not inherit_home

    with tempfile.TemporaryDirectory(prefix="dsh-jev-") as directory:
        temp = Path(directory)
        token = secrets.token_hex(32)
        control = temp / "control"
        control.write_text(token)
        port = temp / "port"
        patch = temp / "patch.yml"
        loader = loader_path()
        command = ([loader] if loader else []) + [
            str(RUNTIME / "jev-proxy"),
            "--listen", "127.0.0.1:0", "--port-file", port,
            "--control-token-file", control, "--config", CONFIG / "jev.toml",
        ]
        if upstream := os.environ.get("DSH_JEV_UPSTREAM_PROXY"):
            command.extend(["--upstream-proxy", upstream])
        with tempfile.TemporaryFile(mode="w+") as log:
            proxy = subprocess.Popen(command, env=proxy_env, stdout=log,
                                     stderr=log, start_new_session=True)
            try:
                base_url = endpoint(proxy, port, log)
                control.unlink()
                if args == ["--check"]:
                    print("dsh-jev: Jev is healthy and its upstream proxy is reachable")
                    return 0
                scratch = Path(directory) / "scratch"
                for name in ("cache", "state", "share", "cargo", "npm-cache"):
                    (scratch / name).mkdir(parents=True)
                git_config = scratch / "gitconfig"
                git_config.write_text("")
                if isolate_home:
                    dsh_env.update(
                        HOME=str(TUI_HOME),
                        DSH_HOME=str(TUI_HOME / ".dsh"),
                    )
                else:
                    # A nested invocation (dsh-jev inside a dsh-jev agent
                    # session) inherits this variable pointing at the parent
                    # session's home; inheriting HOME must not inherit that.
                    dsh_env.pop("DSH_HOME", None)
                if profile == "dsh-tui":
                    dsh_env.update(
                        DSH_TUI_BACKEND="dsh",
                        DSH_TUI_NO_LAUNCHPAD="1",
                        DSH_TUI_WORKSPACE_TARGET=dsh_env.get("DSH_TUI_WORKSPACE_TARGET") or os.getcwd(),
                    )
                dsh_env.update(
                    XDG_CACHE_HOME=str(scratch / "cache"),
                    XDG_STATE_HOME=str(scratch / "state"),
                    XDG_DATA_HOME=str(scratch / "share"),
                    CARGO_HOME=str(scratch / "cargo"),
                    npm_config_cache=str(scratch / "npm-cache"),
                    npm_config_store_dir=str(scratch / "npm-cache" / "pnpm-store"),
                    GIT_CONFIG_GLOBAL=str(git_config),
                )
                if (HOME / ".rustup").is_dir():
                    dsh_env["RUSTUP_HOME"] = str(HOME / ".rustup")
                if os.environ.get("DSH_JEV_DEBUG"):
                    added = sorted(name for name in dsh_env if name not in proxy_env)
                    print("dsh-jev: worker env adds", ", ".join(added), file=sys.stderr)
                patch.write_text(json.dumps(overlay(base_url, token, profile)))
                worker = subprocess.Popen(
                    [DSH, "--profile", profile, "--patch", patch, *args], env=dsh_env
                )
                try:
                    code = worker.wait()
                    return code if code >= 0 else 128 - code
                finally:
                    stop(worker)
            finally:
                stop(proxy)


def interrupt(signum, _frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    os.umask(0o077)
    for sig in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupt)
    try:
        sys.exit(main(sys.argv[1:]))
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, RuntimeError, ValueError) as error:
        sys.exit(f"dsh-jev: {error}")
