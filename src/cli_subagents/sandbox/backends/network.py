"""Shared resolver discovery for inspect network namespaces."""

from __future__ import annotations

import ipaddress
from pathlib import Path


def host_nameservers() -> list[str]:
    """Return non-loopback DNS upstreams; a host stub is unreachable from inspect."""
    result = []
    for source in (Path("/etc/resolv.conf"), Path("/run/systemd/resolve/resolv.conf")):
        try:
            lines = source.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            fields = line.split()
            if len(fields) < 2 or fields[0] != "nameserver":
                continue
            try:
                address = ipaddress.ip_address(fields[1])
            except ValueError:
                continue
            if not address.is_loopback and str(address) not in result:
                result.append(str(address))
        if result:
            break
    return result
