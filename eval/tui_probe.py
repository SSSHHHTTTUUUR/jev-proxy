"""Exercise the installed fullscreen profile in a disposable PTY with no API access."""
import http.server
import os
from pathlib import Path
import pty
import pwd
import re
import select
import shutil
import subprocess
import tempfile
import termios
import threading
import time

ROOT = Path(__file__).resolve().parents[1]


def install_home():
    """The launcher substitutes HOME for an isolated dsh-jev session."""
    override = os.environ.get("JEV_PROBE_HOME")
    if override:
        return Path(override)
    try:
        return Path(pwd.getpwuid(os.getuid()).pw_dir)
    except (KeyError, OSError):
        return Path.home()


HOME = install_home()
if not (HOME / ".local/bin/dsh-jev").is_file():
    raise SystemExit(
        f"tui_probe: installed dsh-jev not found under {HOME}; "
        "set JEV_PROBE_HOME to the account installation root")


class Offline(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


def read_screen(fd, seconds, expected=None):
    data = b""
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if not select.select([fd], [], [], 0.1)[0]:
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break
        if not chunk:
            break
        data += chunk
        if b"\x1b[6n" in chunk:
            os.write(fd, b"\x1b[1;1R")
        if expected and expected in plain(data):
            break
    return data


def plain(data):
    return re.sub(rb"\x1b\[[0-?]*[ -/]*[@-~]", b"", data).decode(errors="replace")


def probe(home, port):
    binary = home / ".local/bin"
    binary.mkdir(parents=True)
    (binary / "dsh").symlink_to((HOME / ".local/bin/dsh").resolve())
    profile = Path(".local/state/dsh-jev/tui-home/.dsh/profiles/dsh-tui")
    shutil.copytree(HOME / profile, home / profile, symlinks=True,
                    ignore=shutil.ignore_patterns(".plugin-manager"))
    prefs = home / ".local/state/dsh-jev/tui-home/.dsh-tui"
    prefs.mkdir()
    (prefs / "onboarding.json").write_text('{"completed":true,"version":1}')
    runtime = home / ".local/lib/dsh-jev"
    runtime.mkdir(parents=True)
    for name in ("jev-proxy", "jev-bridge.mjs", "jev-progress.mjs", "jev-evidence.mjs"):
        shutil.copy2(HOME / ".local/lib/dsh-jev" / name, runtime / name)
    config = home / ".config/dsh"
    config.mkdir(parents=True)
    for provider in ("opencode-go", "openrouter"):
        (config / (provider + "-api-key")).write_text("fixture")
    settings = (ROOT / "config.example.toml").read_text()
    settings = settings.replace('mode = "shadow"', 'mode = "enforce"').replace(
        'workflow_mode = "off"', 'workflow_mode = "advisory"').replace(
        "automatic_diagnostics = false", "automatic_diagnostics = true")
    (config / "jev.toml").write_text(settings)
    cwd = home / "workspace"
    cwd.mkdir()
    master, slave = pty.openpty()
    termios.tcsetwinsize(slave, (36, 132))
    proc = subprocess.Popen([HOME / ".local/bin/dsh-jev", "tui"], cwd=cwd,
                            env=dict(HOME=str(home), PATH=os.environ["PATH"], TERM="xterm-256color",
                                     LANG="C.UTF-8", DSH_JEV_UPSTREAM_PROXY=f"http://127.0.0.1:{port}"),
                            stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    try:
        screen = read_screen(master, 10, "deepseek-v4")
        if b"\x1b[?1049h" not in screen:
            raise RuntimeError("No alternate screen " + plain(screen)[-500:])
        read_screen(master, 1)
        for command, expected in (("status", "bypass=false"), ("off", "bypass=true"),
                                  ("on", "bypass=false"), ("reset", "bypass=false")):
            os.write(master, f"/jev {command}".encode())
            read_screen(master, 0.3)
            os.write(master, b"\r")
            screen = plain(read_screen(master, 5, expected))
            if expected not in screen:
                raise RuntimeError(command + " failed " + screen[-600:])
            print(command, expected)
        os.write(master, b"\x03")
        read_screen(master, 0.3)
        if proc.poll() is None:
            os.write(master, b"\x03")
        proc.wait(timeout=6)
        if proc.returncode != 0:
            raise RuntimeError(f"Unexpected fullscreen exit {proc.returncode}")
        print("fullscreen exit", proc.returncode)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=10)
        os.close(master)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp, http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0), Offline) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            probe(Path(temp), server.server_port)
        finally:
            server.shutdown()
