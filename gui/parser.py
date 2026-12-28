"""Engine discovery, subprocess execution, and parsing for mini_IDS GUI output."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
from pathlib import Path
from typing import Callable


def locate_binary(script_dir: str | os.PathLike[str] | None = None) -> str | None:
    """Find mini_ids.exe in the bundled, local, then development build locations."""
    gui_dir = Path(script_dir) if script_dir else Path(__file__).resolve().parent
    candidates: list[Path] = []

    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        candidates.append(Path(meipass) / "mini_ids.exe")

    candidates.append(gui_dir / "mini_ids.exe")
    candidates.extend(
        gui_dir / relative
        for relative in (
            "..\\build\\mini_ids.exe",
            "..\\cmake-build-debug\\mini_ids.exe",
            "..\\cmake-build-release\\mini_ids.exe",
        )
    )

    seen: set[str] = set()
    for candidate in candidates:
        normalized = os.path.normcase(os.path.abspath(candidate))
        if normalized not in seen:
            seen.add(normalized)
            if candidate.is_file():
                return str(candidate.resolve())
    return None


def _fields(parts: list[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for part in parts:
        key, separator, value = part.partition("=")
        if separator:
            values[key] = value
    return values


def parse_line(line: str) -> tuple[str, dict[str, str]] | None:
    """Parse one supported record from the engine's pipe-delimited output."""
    if line.startswith("ALERT|"):
        parts = line.split("|", 9)
        if len(parts) != 10:
            return None
        fields = _fields(parts[1:])
        expected = ("ts", "sev", "type", "src", "dst", "sport", "dport", "proto", "detail")
        if any(key not in fields for key in expected):
            return None
        return "ALERT", fields

    kind, separator, remainder = line.partition("|")
    if not separator or kind not in {"TIMELINE", "TOP_IP", "ENGINE", "SUMMARY"}:
        return None
    fields = _fields(remainder.split("|"))
    return kind, fields


def format_relative_timestamp(timestamp_us: int, origin_us: int) -> str:
    return f"+{(timestamp_us - origin_us) / 1_000_000:.1f}s"


class EngineWorker:
    """Namespace for subprocess mechanics; the QThread wrapper lives in app.py."""

    @staticmethod
    def run(
        binary_path: str,
        pcap_path: str,
        rules_path: str,
        on_stdout_line: Callable[[str], None],
    ) -> tuple[int, str]:
        command = [binary_path, pcap_path, rules_path, "--gui"]
        options: dict[str, object] = {}
        if sys.platform == "win32":
            options["creationflags"] = subprocess.CREATE_NO_WINDOW

        process = subprocess.Popen(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            bufsize=1,
            **options,
        )
        stderr_chunks: list[str] = []

        def read_stderr() -> None:
            assert process.stderr is not None
            stderr_chunks.append(process.stderr.read())

        stderr_thread = threading.Thread(target=read_stderr, daemon=True)
        stderr_thread.start()
        assert process.stdout is not None
        for output_line in process.stdout:
            on_stdout_line(output_line.rstrip("\r\n"))
        return_code = process.wait()
        stderr_thread.join()
        return return_code, "".join(stderr_chunks).strip()
