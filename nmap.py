"""Nmap integration: service/version scan with XML output parsing."""
from __future__ import annotations

import xml.etree.ElementTree as ET

from app.integrations.tool_runner import run_tool


def parse_nmap_xml(xml_text: str) -> list[dict]:
    services = []
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return services
    for host in root.findall("host"):
        # explicit None checks: an Element with no children is falsy, so `a or b` would be wrong here
        addr_el = host.find("address[@addrtype='ipv4']")
        if addr_el is None:
            addr_el = host.find("address[@addrtype='ipv6']")
        if addr_el is None:
            continue
        ip = addr_el.get("addr")
        for port in host.findall("ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            cpes = [c.text for c in port.findall("service/cpe") if c.text]
            scripts = {s.get("id"): s.get("output", "") for s in port.findall("script")}
            services.append({
                "ip": ip, "port": int(port.get("portid")), "protocol": port.get("protocol", "tcp"),
                "service": (svc.get("name") if svc is not None else "") or "",
                "product": (svc.get("product") if svc is not None else "") or "",
                "version": (svc.get("version") if svc is not None else "") or "",
                "tunnel": (svc.get("tunnel") if svc is not None else "") or "",
                "extrainfo": (svc.get("extrainfo") if svc is not None else "") or "",
                "cpe": cpes[0] if cpes else "", "scripts": scripts,
            })
    return services


async def nmap_scan(nmap_path: str, ips: list[str], ports: list[int], timeout: float = 3600,
                    version_detection: bool = True) -> list[dict]:
    port_arg = ",".join(map(str, ports)) if len(ports) < 65535 else "1-65535"
    args = [nmap_path, "-Pn", "-T4", "--open", "-p", port_arg, "-oX", "-", "--max-retries", "2"]
    if version_detection:
        args += ["-sV", "--version-intensity", "5"]
    args += ips
    res = await run_tool(args, timeout=timeout)
    return parse_nmap_xml(res.stdout)
