"""Shared resolver discovery for inspect network namespaces."""

from __future__ import annotations

import ipaddress
import fcntl
import json
import os
import shutil
import subprocess
from contextlib import contextmanager
from pathlib import Path

from cli_subagents.sandbox.model import PolicyError

BLOCKED_CIDRS = (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
    "169.254.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "224.0.0.0/4", "240.0.0.0/4",
    "::1/128", "fc00::/7", "fe80::/10", "ff00::/8",
)
SLIRP_DNS_ADDRESS = "10.0.2.3"


def require_route_tools() -> tuple[str, str]:
    ip, nsenter = shutil.which("ip"), shutil.which("nsenter")
    if not ip or not nsenter:
        raise PolicyError("inspect networking requires iproute2 (ip) and util-linux nsenter")
    return ip, nsenter


def host_addresses(ip: str) -> list[str]:
    try:
        data = subprocess.run([ip, "-j", "address", "show"], check=True, capture_output=True,
                              text=True, timeout=5)
        rows = json.loads(data.stdout)
        return list(dict.fromkeys(str(ipaddress.ip_interface(item["local"] + "/" + str(item["prefixlen"])).ip)
                                   for row in rows for item in row.get("addr_info", [])
                                   if item.get("local")))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        raise PolicyError(f"inspect could not determine host interface addresses: {exc}") from exc


def pasta_dns_address(ip: str) -> str:
    """Pick an unused virtual resolver address from the reserved 198.18/15 range."""
    try:
        result = subprocess.run([ip, "-j", "address", "show"], check=True, capture_output=True,
                                text=True, timeout=5)
        rows = json.loads(result.stdout)
        networks = [ipaddress.ip_interface(item["local"] + "/" + str(item["prefixlen"])).network
                    for row in rows for item in row.get("addr_info", []) if item.get("local")
                    and ipaddress.ip_address(item["local"]).version == 4]
        routes = subprocess.run([ip, "-j", "route", "show", "table", "all"], check=True,
                                capture_output=True, text=True, timeout=5)
        for row in json.loads(routes.stdout):
            destination = row.get("dst")
            if destination and destination != "default":
                try:
                    networks.append(ipaddress.ip_network(destination, strict=False))
                except ValueError:
                    continue
        for second in (18, 19):
            for third in range(256):
                for fourth in range(1, 255):
                    candidate = ipaddress.ip_address(f"198.{second}.{third}.{fourth}")
                    if not any(candidate in network for network in networks):
                        return str(candidate)
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        raise PolicyError(f"inspect could not select an unused pasta DNS address: {exc}") from exc
    raise PolicyError("inspect could not find an unused virtual pasta DNS address in 198.18.0.0/15")


@contextmanager
def _route_namespace(nsenter: str | None, target_pid: int | None):
    """Build nsenter arguments for the user namespace that owns the target netns."""
    if not nsenter:
        yield [], ()
        return
    if not target_pid or target_pid <= 0:
        raise PolicyError("inspect route setup has no sandbox namespace PID")
    net_fd = None
    try:
        net_fd = os.open(f"/proc/{target_pid}/ns/net", os.O_RDONLY)
        owner_fd = fcntl.ioctl(net_fd, 0xB701)  # NS_GET_USERNS
    except OSError as exc:
        raise PolicyError(f"inspect could not enter the sandbox network namespace owner: {exc}") from exc
    finally:
        if net_fd is not None:
            os.close(net_fd)
    try:
        prefix = [nsenter, f"--user=/proc/self/fd/{owner_fd}",
                  f"--net=/proc/{target_pid}/ns/net", "--preserve-credentials", "--"]
        yield prefix, (owner_fd,)
    finally:
        os.close(owner_fd)


def _default_routes(ip: str, prefix: list[str], runner=subprocess.run, *,
                    pass_fds: tuple[int, ...] = ()) -> dict[int, dict[str, str]]:
    result: dict[int, dict[str, str]] = {}
    for family in (4, 6):
        try:
            proc = runner([*prefix, ip, f"-j", f"-{family}", "route", "show", "default"], check=True,
                          capture_output=True, text=True, timeout=5, pass_fds=pass_fds)
            routes = json.loads(proc.stdout)
            default = next((route for route in routes if route.get("gateway")), None)
            if default:
                gateway = str(ipaddress.ip_address(default["gateway"]))
                device = default.get("dev")
                if not isinstance(device, str) or not device:
                    raise PolicyError(f"inspect namespace IPv{family} default route has no interface")
                result[family] = {"gateway": gateway, "dev": device}
        except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
            raise PolicyError(f"inspect could not determine namespace IPv{family} gateway: {exc}") from exc
    return result


def install_routes(ip: str, *, dns: list[str], host_ips: list[str], allow_networks: list[str],
                   nsenter: str | None = None, target_pid: int | None = None,
                   runner=subprocess.run) -> None:
    """Blackhole local/special destinations, then add DNS and explicit CIDR exceptions."""
    with _route_namespace(nsenter, target_pid) as (prefix, pass_fds):
        defaults = _default_routes(ip, prefix, runner, pass_fds=pass_fds)

        def route(family: int, *args: str) -> None:
            try:
                runner([*prefix, ip, f"-{family}", "route", *args], check=True,
                       capture_output=True, text=True, timeout=5, pass_fds=pass_fds)
            except (OSError, subprocess.SubprocessError) as exc:
                raise PolicyError(f"inspect could not install IPv{family} isolation route: {exc}") from exc

        # User-mode networking may copy a host LAN prefix into the namespace.
        # Those connected routes are more specific than our RFC1918 blackholes,
        # so remove them and retain only an explicit onlink default route.
        for family, default in defaults.items():
            try:
                proc = runner([*prefix, ip, f"-{family}", "-j", "route", "show", "table", "main"],
                              check=True, capture_output=True, text=True, timeout=5, pass_fds=pass_fds)
                routes = json.loads(proc.stdout)
            except (OSError, subprocess.SubprocessError, ValueError, TypeError) as exc:
                raise PolicyError(f"inspect could not enumerate IPv{family} connected routes: {exc}") from exc
            for row in routes:
                destination, device = row.get("dst"), row.get("dev")
                if destination and destination != "default" and row.get("scope") == "link" and device:
                    route(family, "del", str(destination), "dev", str(device))
            route(family, "replace", "default", "via", default["gateway"], "dev", default["dev"], "onlink")

        blocked = [ipaddress.ip_network(item) for item in BLOCKED_CIDRS]
        blocked.extend(ipaddress.ip_network(f"{address}/{32 if ipaddress.ip_address(address).version == 4 else 128}")
                       for address in host_ips)
        for network in blocked:
            route(network.version, "replace", "blackhole", str(network))
        exceptions = [ipaddress.ip_address(item) for item in dns]
        exceptions.extend(ipaddress.ip_network(item, strict=False) for item in allow_networks)
        for item in exceptions:
            family = item.version
            default = defaults.get(family)
            if not default:
                raise PolicyError(f"inspect has no IPv{family} namespace gateway for DNS/network exception {item}")
            network = (ipaddress.ip_network(f"{item}/{32 if family == 4 else 128}")
                       if isinstance(item, ipaddress.IPv4Address | ipaddress.IPv6Address) else item)
            route(family, "replace", str(network), "via", default["gateway"], "dev", default["dev"], "onlink")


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


def pasta_dns_host(nameservers: list[str]) -> str:
    """Choose an IPv4 upstream for pasta's private virtual DNS address."""
    for address in nameservers:
        try:
            if ipaddress.ip_address(address).version == 4:
                return address
        except ValueError:
            continue
    raise PolicyError("inspect pasta networking requires an IPv4 host DNS upstream")
