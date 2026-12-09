"""Share mode helpers: which LAN address this laptop uses, and noticing when the network changes.

`parry serve --share` binds to the LAN address only while it stays the same. When the address changes or
disappears (new Wi-Fi, VPN up/down, customer site), sharing turns itself off and the hub keeps serving on
127.0.0.1 only.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Awaitable, Callable

PROBES = ("10.255.255.255", "172.31.255.255", "192.168.255.255", "198.18.0.1")


def lan_ip(target: str | None = None) -> str | None:
    """The source address the OS would use for the LAN. A UDP connect sends no packets."""
    for dest in ([target] if target else []) + list(PROBES):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.connect((dest, 9))
                ip = s.getsockname()[0]
            if ip and not ip.startswith(("127.", "0.")):
                return ip
        except OSError:
            continue
    return None


def still_assigned(ip: str) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.bind((ip, 0))
        return True
    except OSError:
        return False


def default_team_subnet(ip: str, prefix: int = 24) -> str:
    return str(ipaddress.ip_network(f"{ip}/{prefix}", strict=False))


async def watch(initial: str, on_change: Callable[[str, str | None], Awaitable[None]], interval: float = 10.0,
                probe: Callable[[], str | None] = lan_ip, assigned: Callable[[str], bool] = still_assigned) -> None:
    while True:
        await asyncio.sleep(interval)
        cur = probe()
        if cur != initial or not assigned(initial):
            await on_change(initial, cur)
            return
