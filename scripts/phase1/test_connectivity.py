#!/usr/bin/env python3
"""
StarsBoxPvp - Phase 1 connectivity test.

Phase 1 ONLY:
- Opens a plain TCP connection to the configured SFTP and/or RCON port.
- Does NOT authenticate (no username/password is sent anywhere).
- Does NOT send any RCON packet or command.
- Does NOT upload, download, create, modify, or delete any file.
- For SFTP/SSH only, passively reads the server greeting if one arrives
  immediately after connecting. Nothing is transmitted for this check.
- Never prints hostnames, ports, usernames, or any credential.
  Socket error messages are deliberately discarded because they may
  contain the host/port they were raised for.

Configuration is read from environment variables, which the GitHub
Actions workflow fills from GitHub Repository Variables:

    MC_SFTP_HOST    (required when testing SFTP)
    MC_SFTP_PORT    (optional; default 22)
    MC_RCON_HOST    (required when testing RCON)
    MC_RCON_PORT    (optional; default 25575)
    TEST_TARGET     both | sftp_only | rcon_only   (default: both)
    CONNECT_TIMEOUT seconds, clamped to 1..30      (default: 10)
"""

from __future__ import annotations

import os
import socket
import sys
import time
from dataclasses import dataclass

DEFAULT_TIMEOUT = 10.0
DEFAULT_SFTP_PORT = 22
DEFAULT_RCON_PORT = 25575
BANNER_WAIT_SECONDS = 3.0


@dataclass
class Result:
    label: str
    ok: bool
    message: str


def parse_timeout() -> float:
    raw = os.getenv("CONNECT_TIMEOUT", "").strip()
    if not raw:
        return DEFAULT_TIMEOUT
    try:
        value = float(raw)
        if value <= 0:
            raise ValueError
    except ValueError:
        print("[WARN] CONNECT_TIMEOUT غير صالح؛ تم استخدام 10 ثوانٍ كمهلة افتراضية.")
        return DEFAULT_TIMEOUT
    return min(max(value, 1.0), 30.0)


def write_summary(lines: list[str]) -> None:
    path = os.getenv("GITHUB_STEP_SUMMARY", "").strip()
    if not path:
        return
    try:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
    except OSError:
        # The console output remains the primary result; never fail on this.
        pass


def check_target(
    label: str,
    host_var: str,
    port_var: str,
    default_port: int,
    timeout: float,
    read_banner: bool,
) -> Result:
    host = os.getenv(host_var, "").strip()
    if not host:
        return Result(
            label,
            False,
            f"خطأ في الإعداد: المتغير {host_var} غير مضبوط في GitHub Variables. "
            "راجع قسم الإعداد في README.",
        )

    raw_port = os.getenv(port_var, "").strip()
    if raw_port:
        try:
            port = int(raw_port)
        except ValueError:
            return Result(
                label,
                False,
                f"خطأ في الإعداد: المتغير {port_var} يجب أن يحتوي على رقم منفذ فقط.",
            )
        if not 1 <= port <= 65535:
            return Result(
                label,
                False,
                f"خطأ في الإعداد: المتغير {port_var} خارج نطاق المنافذ الصالح (1-65535).",
            )
    else:
        port = default_port

    started = time.perf_counter()
    banner_received = False
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if read_banner:
                # Passive read only: SFTP/SSH servers send a greeting line
                # immediately upon connection. We send nothing and log in
                # with nothing. Absence of a greeting is not a failure.
                try:
                    sock.settimeout(min(BANNER_WAIT_SECONDS, timeout))
                    data = sock.recv(64)
                    banner_received = data.startswith(b"SSH-")
                except OSError:
                    banner_received = False
    except socket.gaierror:
        return Result(
            label,
            False,
            "تعذّر تحويل اسم المضيف إلى عنوان. تحقق من قيمة متغير المضيف "
            "(بدون http:// وبدون مسافات) كما هي في لوحة تحكم الاستضافة.",
        )
    except ConnectionRefusedError:
        return Result(
            label,
            False,
            "رُفض الاتصال: المنفذ مغلق أو لا توجد خدمة تستمع عليه. "
            "تحقق أن السيرفر يعمل وأن رقم المنفذ مضبوط تمامًا كما في اللوحة.",
        )
    except TimeoutError:
        return Result(
            label,
            False,
            "انتهت المهلة دون استجابة. تحقق أن السيرفر يعمل، "
            "وأن المضيف والمنفذ في Variables مطابقان للوحة التحكم، ثم أعد المحاولة يدويًا.",
        )
    except OSError:
        # Deliberately no exception text here: it can embed host/port values.
        return Result(
            label,
            False,
            "تعذّر الاتصال لأسباب شبكية. تحقق من عمل السيرفر ومن قيم Variables ثم أعد المحاولة.",
        )

    elapsed_ms = int((time.perf_counter() - started) * 1000)

    if label == "SFTP":
        if banner_received:
            detail = "وتم استلام تحية SSH من الخدمة دون إرسال أي بيانات دخول."
        else:
            detail = (
                "ولم تصل تحية SSH خلال الانتظار القصير؛ "
                "قد يكون هذا طبيعيًا ولا يعني وحده فشل الوصول."
            )
        return Result(
            label,
            True,
            f"المنفذ مفتوح ويمكن الوصول إليه TCP خلال {elapsed_ms} مللي ثانية، {detail}",
        )

    # RCON: we connected and closed immediately without sending any packet.
    return Result(
        label,
        True,
        f"المنفذ مفتوح ويمكن الوصول إليه TCP خلال {elapsed_ms} مللي ثانية. "
        "تم إغلاق الاتصال فورًا دون إرسال حزمة دخول أو أي أمر.",
    )


def main() -> int:
    target = os.getenv("TEST_TARGET", "both").strip().lower() or "both"
    timeout = parse_timeout()

    checks: list[tuple[str, str, str, int, bool]] = []
    if target in ("both", "sftp_only"):
        checks.append(("SFTP", "MC_SFTP_HOST", "MC_SFTP_PORT", DEFAULT_SFTP_PORT, True))
    if target in ("both", "rcon_only"):
        checks.append(("RCON", "MC_RCON_HOST", "MC_RCON_PORT", DEFAULT_RCON_PORT, False))

    if not checks:
        message = "قيمة TEST_TARGET غير معروفة؛ القيم المقبولة: both أو sftp_only أو rcon_only."
        print(f"[CONFIG] {message}")
        write_summary(
            [
                "## StarsBoxPvp — Phase 1 result",
                "",
                f"- [CONFIG] ✗ {message}",
            ]
        )
        return 2

    print("StarsBoxPvp — Phase 1: اختبار وصول TCP فقط")
    print("بدون تسجيل دخول، وبدون إرسال أي أمر، وبدون أي تعديل على ملفات السيرفر.")
    print("")

    results: list[Result] = []
    for label, host_var, port_var, default_port, read_banner in checks:
        result = check_target(label, host_var, port_var, default_port, timeout, read_banner)
        results.append(result)
        mark = "✓" if result.ok else "✗"
        print(f"[{result.label}] {mark} {result.message}")

    all_ok = all(r.ok for r in results)
    final = (
        "النتيجة: نجح اختبار الوصول للهدف/الأهداف المطلوبة. "
        "توقف هنا وراجع النتائج قبل الموافقة على أي مرحلة تالية."
        if all_ok
        else "النتيجة: لم تنجح كل اختبارات الوصول. راجع رسائل الإعداد/الاتصال أعلاه وREADME، ثم أعد التشغيل يدويًا بعد التصحيح."
    )
    print("")
    print(final)

    summary_lines = [
        "## StarsBoxPvp — Phase 1 result",
        "",
        "- TCP reachability only — no login attempted, no commands sent, no files changed.",
        "- Connection values are not shown in this summary by design.",
        "",
    ]
    for result in results:
        mark = "✓" if result.ok else "✗"
        summary_lines.append(f"- [{result.label}] {mark} {result.message}")
    summary_lines += ["", final]
    write_summary(summary_lines)

    return 0 if all_ok else 1


if __name__ == "__main__":
    sys.exit(main())
