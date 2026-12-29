resource "routeros_interface_bridge" "bridge" {
  name              = "bridge"
  comment           = "LAN bridge"
  admin_mac         = "04:F4:1C:B6:6A:A7"
  vlan_filtering    = true
  frame_types       = "admit-all"
  pvid              = 1
  ingress_filtering = false
  mvrp              = false
}

resource "routeros_interface_bridge_port" "bridge_ports" {
  for_each = {
    ether1 = { pvid = 1, frame_types = "admit-all" }
    ether2 = { pvid = 1, frame_types = "admit-all" }
    ether3 = { pvid = 30, frame_types = "admit-only-untagged-and-priority-tagged" }
    ether4 = { pvid = 20, frame_types = "admit-only-untagged-and-priority-tagged" }
    ether5 = { pvid = 20, frame_types = "admit-only-untagged-and-priority-tagged" }
    ether6 = { pvid = 30, frame_types = "admit-only-untagged-and-priority-tagged" }
    ether7 = { pvid = 1, frame_types = "admit-all" }
    ether8 = { pvid = 1, frame_types = "admit-all" }
  }

  bridge      = routeros_interface_bridge.bridge.name
  interface   = each.key
  pvid        = each.value.pvid
  frame_types = each.value.frame_types
}

# ether1 uplinks to a MikroTik switch (VLAN-aware) in front of the UGREEN
# 35372US PoE switch. Downstream gear is not powered from ether1, so PoE-out
# is disabled.
resource "routeros_interface_ethernet" "ether1" {
  factory_name = "ether1"
  name         = "ether1"
  poe_out      = "off"
}

resource "routeros_interface_vlan" "vlans" {
  for_each = {
    for name, net in var.networks :
    name => net if name != "lan"
  }

  interface = routeros_interface_bridge.bridge.name
  name      = each.key
  vlan_id   = each.value.vlan_id
}

resource "routeros_interface_bridge_vlan" "tagged" {
  for_each = {
    for name, net in var.networks :
    name => net if name != "lan"
  }

  comment = each.key
  bridge  = routeros_interface_bridge.bridge.name
  # Two tagged uplinks carry VLAN 20/30: ether1 -> unmanaged switch -> AP
  # (wireless iot/guest SSIDs), ether8 -> CSS318 (wired iot). Native VLAN 1
  # (LAN, 10.0.10.x) stays untagged on both. Do NOT drop either port.
  vlan_ids = [each.value.vlan_id]
  tagged   = ["bridge", "ether1", "ether8"]
  untagged = each.value.untagged_ports
}

resource "routeros_interface_list" "wan" { name = "WAN" }

resource "routeros_interface_list" "lan" { name = "LAN" }

resource "routeros_interface_list_member" "wan" {
  interface = "sfp-sfpplus1"
  list      = routeros_interface_list.wan.name
}

resource "routeros_interface_list_member" "lan_bridge" {
  interface = routeros_interface_bridge.bridge.name
  list      = routeros_interface_list.lan.name
}

resource "routeros_ip_address" "lan" {
  interface = "bridge"
  address   = "10.0.${var.networks.lan.vlan_id}.1/24"
  network   = "10.0.${var.networks.lan.vlan_id}.0"
  comment   = "LAN"
}

resource "routeros_ip_address" "iot" {
  interface = "iot"
  address   = "10.0.${var.networks.iot.vlan_id}.1/24"
  network   = "10.0.${var.networks.iot.vlan_id}.0"
  comment   = "VLAN ${var.networks.iot.vlan_id}"
}

resource "routeros_ip_address" "guest" {
  interface = "guest"
  address   = "10.0.${var.networks.guest.vlan_id}.1/24"
  network   = "10.0.${var.networks.guest.vlan_id}.0"
  comment   = "VLAN ${var.networks.guest.vlan_id}"
}

resource "routeros_ip_address" "wireguard" {
  interface = "wireguard"
  address   = "10.6.6.1/24"
  network   = "10.6.6.0"
  comment   = "Wireguard Int"
}

resource "routeros_ip_dhcp_client" "wan" {
  interface = "sfp-sfpplus1"
}
