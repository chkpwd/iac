resource "routeros_dns" "dns-server" {
  allow_remote_requests = true
  servers               = ["1.1.1.1", "8.8.8.8"]

  # Lets LAN and Guest discover AirPlay receivers on IoT. Needs RouterOS 7.16+.
  # The repeater forwards everything, so firewall.tf limits Guest to the TV. Those
  # rules match the TV's advertised name ("Living Room") and hostname ("localhost").
  mdns_repeat_ifaces = [
    routeros_interface_bridge.bridge.name,
    routeros_interface_vlan.vlans["iot"].name,
    routeros_interface_vlan.vlans["guest"].name,
  ]
}

# Static records migrated off gravity. External-DNS (txt registry, owner
# "mikrotik") only touches records it created for k8s Gateway/CRD sources, so
# these Terraform-managed entries coexist safely.
locals {
  dns_records = jsondecode(file("${path.root}/dns_records.json"))
}

resource "routeros_ip_dns_record" "static" {
  for_each = { for record in local.dns_records : record.name => record }

  name            = each.value.name
  type            = each.value.type
  ttl             = "1h"
  comment         = "Managed by Terraform"
  address         = each.value.type == "A" ? each.value.value : null
  cname           = each.value.type == "CNAME" ? each.value.value : null
  match_subdomain = try(each.value.match_subdomain, false)
}
