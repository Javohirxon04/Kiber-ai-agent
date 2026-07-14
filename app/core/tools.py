"""Local cybersecurity tools used by the on-premise CyberAgent.

The functions in this module intentionally avoid external binaries such as
Nmap and do not call any third-party services. They are designed for defensive
checks against systems the operator owns or is explicitly authorized to test.
"""

from __future__ import annotations

import ipaddress
import platform
import socket
import subprocess
import time
from typing import Iterable


DEFAULT_PORTS: tuple[int, ...] = (21, 22, 80, 443, 8080)

COMMON_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    80: "http",
    443: "https",
    8080: "http-alt",
}


def _validate_ip(target_ip: str) -> str:
    """Validate and normalize an IP address string."""
    try:
        return str(ipaddress.ip_address(target_ip.strip()))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {target_ip!r}") from exc


def ping_target(target_ip: str, timeout: int = 3) -> dict:
    """Check whether a target IP responds to ICMP echo.

    Args:
        target_ip: IPv4 or IPv6 address to check.
        timeout: Maximum command timeout in seconds.

    Returns:
        A JSON-serializable dictionary with reachability and diagnostics.
    """
    started_at = time.perf_counter()

    try:
        normalized_ip = _validate_ip(target_ip)
    except ValueError as exc:
        return {
            "tool": "ping_target",
            "target_ip": target_ip,
            "reachable": False,
            "status": "invalid_target",
            "latency_ms": None,
            "return_code": None,
            "error": str(exc),
        }

    timeout = max(1, int(timeout))
    system_name = platform.system().lower()

    if system_name == "windows":
        command = ["ping", "-n", "1", "-w", str(timeout * 1000), normalized_ip]
    else:
        command = ["ping", "-c", "1", "-W", str(timeout), normalized_ip]

    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            check=False,
            text=True,
            timeout=timeout + 2,
        )
    except subprocess.TimeoutExpired as exc:
        return {
            "tool": "ping_target",
            "target_ip": normalized_ip,
            "reachable": False,
            "status": "timeout",
            "latency_ms": round((time.perf_counter() - started_at) * 1000, 2),
            "return_code": None,
            "error": f"Ping command timed out: {exc}",
        }
    except OSError as exc:
        return {
            "tool": "ping_target",
            "target_ip": normalized_ip,
            "reachable": False,
            "status": "execution_error",
            "latency_ms": round((time.perf_counter() - started_at) * 1000, 2),
            "return_code": None,
            "error": f"Unable to execute ping command: {exc}",
        }

    reachable = completed.returncode == 0
    return {
        "tool": "ping_target",
        "target_ip": normalized_ip,
        "reachable": reachable,
        "status": "reachable" if reachable else "unreachable",
        "latency_ms": round((time.perf_counter() - started_at) * 1000, 2),
        "return_code": completed.returncode,
        "stdout": completed.stdout.strip()[-800:],
        "stderr": completed.stderr.strip()[-800:],
        "error": None if reachable else "No ICMP response from target.",
    }


def scan_ports(
    target_ip: str,
    ports: Iterable[int] | None = None,
    timeout: float = 1.0,
) -> dict:
    """Scan important TCP ports on a target using Python sockets only.

    Args:
        target_ip: IPv4 or IPv6 address to scan.
        ports: Optional iterable of TCP ports. Defaults to critical ports.
        timeout: Per-port socket timeout in seconds.

    Returns:
        A JSON-serializable dictionary containing per-port scan results.
    """
    started_at = time.perf_counter()

    try:
        normalized_ip = _validate_ip(target_ip)
    except ValueError as exc:
        return {
            "tool": "scan_ports",
            "target_ip": target_ip,
            "status": "invalid_target",
            "open_ports": [],
            "closed_ports": [],
            "filtered_ports": [],
            "results": [],
            "duration_ms": 0,
            "error": str(exc),
        }

    selected_ports = tuple(ports or DEFAULT_PORTS)
    results: list[dict] = []

    for port in selected_ports:
        try:
            port_number = int(port)
            if not 1 <= port_number <= 65535:
                raise ValueError("Port must be between 1 and 65535.")
        except (TypeError, ValueError) as exc:
            results.append(
                {
                    "port": port,
                    "service": "unknown",
                    "state": "invalid",
                    "error": str(exc),
                }
            )
            continue

        service = COMMON_SERVICES.get(port_number, "unknown")
        try:
            with socket.create_connection(
                (normalized_ip, port_number),
                timeout=max(0.1, float(timeout)),
            ):
                state = "open"
                error = None
        except socket.timeout:
            state = "filtered"
            error = "Connection timed out."
        except ConnectionRefusedError:
            state = "closed"
            error = "Connection refused."
        except OSError as exc:
            state = "closed"
            error = str(exc)

        results.append(
            {
                "port": port_number,
                "service": service,
                "state": state,
                "error": error,
            }
        )

    open_ports = [item["port"] for item in results if item["state"] == "open"]
    closed_ports = [item["port"] for item in results if item["state"] == "closed"]
    filtered_ports = [
        item["port"] for item in results if item["state"] == "filtered"
    ]

    return {
        "tool": "scan_ports",
        "target_ip": normalized_ip,
        "status": "completed",
        "open_ports": open_ports,
        "closed_ports": closed_ports,
        "filtered_ports": filtered_ports,
        "results": results,
        "duration_ms": round((time.perf_counter() - started_at) * 1000, 2),
        "error": None,
    }
