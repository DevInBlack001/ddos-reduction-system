"""Raw QEMU: launched from a spec in lab.conf, tracked by pidfile, driven over QMP."""
import errno
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import threading
import time
from pathlib import Path

from labctl.config import VmSpec
from labctl.vms.base import ALL_ACTIONS, VmResult, valid_snapshot_name

QMP_LINE_CAP = 65536
QMP_MAX_LINES = 50
_INVALID_SNAP = VmResult(False, "error", "snapshot names use letters, digits, dot, dash, underscore")
_SNAP_ROW = re.compile(r"^\S+\s+(\S+)\s")


class QemuDriver:
    def __init__(self, spec: VmSpec, start_timeout: float = 10.0, quit_wait: float = 5.0):
        self.spec = spec
        self.start_timeout = start_timeout
        self.quit_wait = quit_wait

    def capabilities(self) -> set[str]:
        return ALL_ACTIONS - {"ip"}

    def _read_pid(self) -> tuple[int | None, VmResult | None]:
        path = self.spec.qemu.pidfile
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except FileNotFoundError:
            return None, None
        except PermissionError:
            return None, VmResult(False, "permission_blocked", f"cannot read {path}")
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, VmResult(False, "error", f"{path} is a symlink and was not followed")
            return None, VmResult(False, "error", str(exc))
        try:
            text = os.read(fd, 32).decode("ascii", "replace").strip()
        finally:
            os.close(fd)
        return (int(text) if text.isdigit() else None), None

    @staticmethod
    def _is_qemu(pid: int) -> bool:
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes()[:4096]
        except OSError:
            return False
        return b"qemu" in cmdline

    def status(self) -> VmResult:
        pid, err = self._read_pid()
        if err:
            return err
        if pid is not None and self._is_qemu(pid):
            return VmResult(True, "running", f"pid {pid}")
        return VmResult(True, "stopped", "")

    def _qmp(self, execute: str, arguments: dict | None = None, timeout: float = 5.0):
        path = self.spec.qemu.qmp
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(timeout)
        try:
            s.connect(path)
            f = s.makefile("rwb")

            def send(command: str, args: dict | None) -> None:
                body = {"execute": command}
                if args:
                    body["arguments"] = args
                f.write(json.dumps(body).encode() + b"\n")
                f.flush()

            def reply():
                for _ in range(QMP_MAX_LINES):
                    line = f.readline(QMP_LINE_CAP)
                    if not line:
                        raise OSError("QMP socket closed")
                    msg = json.loads(line)
                    if "return" in msg:
                        return msg["return"]
                    if "error" in msg:
                        raise RuntimeError(str(msg["error"].get("desc", msg["error"]))[:200])
                raise OSError("no QMP reply")

            f.readline(QMP_LINE_CAP)
            send("qmp_capabilities", None)
            reply()
            send(execute, arguments)
            return True, reply()
        except (OSError, ValueError, RuntimeError) as exc:
            return False, f"QMP: {exc}"
        finally:
            s.close()

    def _hmp(self, line: str):
        return self._qmp("human-monitor-command", {"command-line": line})

    def start(self) -> VmResult:
        current = self.status()
        if current.state == "running":
            return VmResult(True, "running", "already running")
        if not current.ok:
            return current
        try:
            argv = shlex.split(self.spec.qemu.cmd)
        except ValueError as exc:
            return VmResult(False, "error", f"launch spec is malformed: {exc}")
        if not argv or not os.path.basename(argv[0]).startswith("qemu"):
            return VmResult(False, "error", "the launch command must run a qemu binary")
        if "/" not in argv[0]:
            found = shutil.which(argv[0])
            if not found:
                return VmResult(False, "not_installed", f"{argv[0]} was not detected")
            argv[0] = found
        try:
            proc = subprocess.Popen(
                argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, start_new_session=True,
            )
        except PermissionError as exc:
            return VmResult(False, "permission_blocked", str(exc))
        except OSError as exc:
            return VmResult(False, "error", str(exc))
        threading.Thread(target=proc.wait, daemon=True).start()
        end = time.time() + self.start_timeout
        while time.time() < end:
            state = self.status()
            if state.state == "running" and os.path.exists(self.spec.qemu.qmp):
                return state
            code = proc.poll()
            if code not in (None, 0):
                return VmResult(False, "error", f"qemu exited with code {code}")
            time.sleep(0.1)
        return VmResult(False, "error", "qemu did not write its pidfile in time")

    def stop(self) -> VmResult:
        current = self.status()
        if current.state != "running":
            return VmResult(current.ok, current.state, "not running" if current.ok else current.message)
        ok, detail = self._qmp("system_powerdown")
        if not ok:
            return VmResult(False, "error", str(detail))
        return VmResult(True, self.status().state, "powerdown requested")

    def force_stop(self) -> VmResult:
        current = self.status()
        if current.state != "running":
            return VmResult(current.ok, current.state, "not running" if current.ok else current.message)
        self._qmp("quit")
        end = time.time() + self.quit_wait
        while time.time() < end and self.status().state == "running":
            time.sleep(0.1)
        pid, _ = self._read_pid()
        if pid is not None and self._is_qemu(pid):
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            for _ in range(30):
                if not self._is_qemu(pid):
                    break
                time.sleep(0.1)
        return VmResult(True, self.status().state, "")

    def _hmp_action(self, line: str) -> VmResult:
        if self.status().state != "running":
            return VmResult(False, "error", "the VM must be running")
        ok, detail = self._hmp(line)
        if not ok:
            return VmResult(False, "error", str(detail))
        return VmResult(not str(detail).strip(), self.status().state, str(detail).strip()[:200])

    def snapshot(self, name: str) -> VmResult:
        return self._hmp_action(f"savevm {name}") if valid_snapshot_name(name) else _INVALID_SNAP

    def restore(self, name: str) -> VmResult:
        return self._hmp_action(f"loadvm {name}") if valid_snapshot_name(name) else _INVALID_SNAP

    def list_snapshots(self) -> VmResult:
        if self.status().state != "running":
            return VmResult(False, "error", "the VM must be running")
        ok, detail = self._hmp("info snapshots")
        if not ok:
            return VmResult(False, "error", str(detail))
        names = []
        for line in str(detail).splitlines():
            m = _SNAP_ROW.match(line)
            if m and m.group(1) not in ("TAG", "ID") and not line.startswith(("ID", "List", "There")):
                names.append(m.group(1))
        return VmResult(True, "unknown", "", names[:200])
