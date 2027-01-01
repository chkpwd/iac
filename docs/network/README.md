# Network map

![Network map](network.svg)

`generate.py` reads `terraform/mikrotik` and writes `network.d2`, and [D2](https://d2lang.com) draws that
as `network.svg`. Redraw it after changing the router config:

```console
brew install uv d2
task network:map
```

The switch and access point names on `ether1` and `ether8` come from `TRUNK_NEIGHBOURS` in
`generate.py`, because Terraform only mentions them in comments.
