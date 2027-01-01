#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["python-hcl2==8.4.0"]
# ///
"""Print a D2 map of the network, read from terraform/mikrotik.

Run it with `task network:map`. It reads files only: no Terraform state, no
secrets and no connection to the router.
"""

import ipaddress
import json
import math
import re
import sys
from pathlib import Path

import hcl2

TF_DIR = Path(__file__).resolve().parents[2] / "terraform" / "mikrotik"

# What hangs off each trunk port. Terraform only says this in comments
# (interfaces.tf), so update it here when the cabling changes.
TRUNK_NEIGHBOURS = {
    "ether1": "PoE switch, Wi-Fi AP",
    "ether8": "CSS318 switch",
}

TITLES = {"lan": "LAN", "iot": "IoT", "guest": "Guest"}

STYLE = """\
direction: down

classes: {
  internet: {shape: cloud; style: {fill: "#f1f5f9"; stroke: "#475569"}}
  router: {style: {fill: "#f8fafc"; stroke: "#334155"; border-radius: 8}}
  lan: {style: {fill: "#dbeafe"; stroke: "#2563eb"; font-color: "#1e3a8a"; border-radius: 6}}
  iot: {style: {fill: "#dcfce7"; stroke: "#16a34a"; font-color: "#14532d"; border-radius: 6}}
  guest: {style: {fill: "#ffedd5"; stroke: "#ea580c"; font-color: "#7c2d12"; border-radius: 6}}
  trunk: {style: {fill: "#e2e8f0"; stroke: "#475569"; font-color: "#1e293b"; border-radius: 6}}
  k8s: {style: {fill: "#ede9fe"; stroke: "#7c3aed"; font-color: "#4c1d95"; border-radius: 6}}
  vpn: {style: {fill: "#fce7f3"; stroke: "#db2777"; font-color: "#831843"; border-radius: 6}}
  dns-only: {style.stroke-dash: 4}
}
"""


def clean(value):
    """Drop the quotes python-hcl2 keeps around strings and quoted keys."""
    if isinstance(value, dict):
        return {clean(k): clean(v) for k, v in value.items()}
    if isinstance(value, list):
        return [clean(v) for v in value]
    if isinstance(value, str) and len(value) > 1 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def load_terraform():
    resources, variables, local_values = {}, {}, {}
    for path in sorted(TF_DIR.glob("*.tf")):
        with path.open() as f:
            doc = clean(hcl2.load(f))
        for block in doc.get("resource", []):
            for kind, named in block.items():
                resources.setdefault(kind, {}).update(named)
        for block in doc.get("variable", []):
            for name, body in block.items():
                variables[name] = body.get("default")
        for block in doc.get("locals", []):
            local_values.update(block)
    return resources, variables, local_values


def resolve(text, networks):
    """Fill in ${var.networks.<name>.vlan_id}, the one reference addresses use."""
    out = re.sub(
        r"\$\{var\.networks\.(\w+)\.vlan_id\}",
        lambda m: str(networks[m[1]]["vlan_id"]),
        text,
    )
    if "${" in out:
        sys.exit(f"generate.py can't work out this Terraform expression: {text}")
    return out


def text(*lines):
    return json.dumps("\n".join(lines), ensure_ascii=False)


def box(key, label, *classes):
    return f"{json.dumps(key)}: {label} {{class: [{'; '.join(classes)}]}}"


def group(key, label, cls, columns, children):
    return [
        f"{key}: {label} {{",
        f"  class: {cls}",
        f"  grid-rows: {math.ceil(len(children) / columns)}",
        f"  grid-columns: {columns}",
        "  grid-gap: 12",
        *[f"  {line}" for line in children],
        "}",
    ]


def main():
    resources, variables, local_values = load_terraform()
    leases = json.loads((TF_DIR / "leases.json").read_text())
    records = json.loads((TF_DIR / "dns_records.json").read_text())

    networks = variables["networks"]
    addresses = {
        name: ipaddress.ip_interface(resolve(body["address"], networks))
        for name, body in resources["routeros_ip_address"].items()
    }
    k8s_nodes = local_values["k8s_nodes"]
    bgp = resources["routeros_routing_bgp_connection"]["k8s_nodes"]
    wan_port = resources["routeros_interface_list_member"]["wan"]["interface"]
    bridge_ports = resources["routeros_interface_bridge_port"]["bridge_ports"]["for_each"]
    trunks = [
        p
        for p in resources["routeros_interface_bridge_vlan"]["tagged"]["tagged"]
        if p != "bridge"
    ]
    # The LAN is the bridge's untagged network, so its ports use the bridge PVID.
    bridge_pvid = resources["routeros_interface_bridge"]["bridge"]["pvid"]
    by_pvid = {
        bridge_pvid if name == "lan" else net["vlan_id"]: name
        for name, net in networks.items()
    }

    # Devices: DHCP reservations, then DNS records for addresses with none.
    devices = {
        name: {ipaddress.ip_address(l["address"]): (l["name"], True) for l in leases[name]}
        for name in networks
    }
    for record in records:
        if record["type"] != "A":
            continue
        ip = ipaddress.ip_address(record["value"])
        for name in networks:
            if ip in addresses[name].network:
                host = record["name"].removesuffix("." + variables["domain"])
                devices[name].setdefault(ip, (host, False))

    out = [
        "# Generated from terraform/mikrotik by docs/network/generate.py.",
        "# Don't edit: run `task network:map`.",
        STYLE,
        "internet: Internet {class: internet}",
        "",
    ]

    ports = [box(wan_port, text(wan_port, "WAN"), "trunk")]
    for port, body in bridge_ports.items():
        if port in trunks:
            note = TRUNK_NEIGHBOURS.get(port, "trunk")
            ports.append(box(port, text(port, "all networks", note), "trunk"))
        else:
            name = by_pvid[body["pvid"]]
            ports.append(box(port, text(port, TITLES.get(name, name)), name))
    identity = resources["routeros_system_identity"]["identity"]["name"]
    out += group("router", text(f"{identity} (MikroTik router)"), "router", len(ports), ports)
    out.append("")

    peers = []
    for body in resources["routeros_interface_wireguard_peer"].values():
        host = re.search(r"cidrhost\(.*,\s*(\d+)\)", body["allowed_address"][0])
        if not host:
            sys.exit(f"generate.py can't read the WireGuard peer {body['comment']}")
        ip = addresses["wireguard"].network[int(host[1])]
        peers.append(box(body["comment"], text(body["comment"], str(ip)), "vpn"))
    out += group(
        "wireguard", text(f"WireGuard · {addresses['wireguard'].network}"), "vpn", len(peers), peers
    )
    out.append("")

    for name, net in networks.items():
        tag = "untagged" if name == "lan" else f"VLAN {net['vlan_id']}"
        children = []
        for ip, (host, reserved) in sorted(devices[name].items()):
            if str(ip) in k8s_nodes.values():
                continue
            extra = [] if reserved else ["dns-only"]
            children.append(box(host, text(host, str(ip)), name, *extra))
        title = TITLES.get(name, name)
        label = text(f"{title} · {addresses[name].network} · {tag}")
        out += group(name, label, name, 3 if len(children) > 8 else 2, children)
        out.append("")

    nodes = [box(host, text(host, ip), "k8s") for host, ip in k8s_nodes.items()]
    out += group("k8s", text("Kubernetes nodes (on LAN)"), "k8s", 1, nodes)
    out.append("")

    forwards = [
        rule
        for rule in local_values["nat_rules"].values()
        if rule["action"] == "dst-nat" and rule.get("in_interface_list") == "WAN"
    ]
    services = [
        box(
            rule["comment"],
            text(
                rule["comment"],
                f"{rule['protocol']} {rule['dst_port']}",
                f"to {rule['to_addresses']}:{rule['to_ports']}",
            ),
            "k8s",
        )
        for rule in forwards
    ]
    out += group("exposed", text("Open to the internet"), "k8s", 1, services)
    out.append("")

    out.append(f"internet -> router: {text(wan_port)}")
    out.append("wireguard -> router: VPN {style.stroke-dash: 4}")
    out += [f"router -- {name}" for name in networks]
    asns = f"BGP AS {bgp['as']} / AS {bgp['remote'][0]['as']}"
    out.append(f"router <-> k8s: {text(asns)} {{style.stroke-dash: 4}}")
    out.append(f"k8s -> exposed: serves")
    out.append("")
    out.append(
        "note: Dashed box = DNS record only, no DHCP reservation "
        "{shape: text; near: bottom-left; style.font-size: 16}"
    )
    print("\n".join(out))


if __name__ == "__main__":
    main()
