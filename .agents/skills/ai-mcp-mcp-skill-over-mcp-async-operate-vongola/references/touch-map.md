# Touch map — ai-mcp-mcp-skill-over-mcp-async-operate-vongola

What this skill touches across the estate, extracted from the
bundle's own text. Paths use $-variable form wherever a variable
form exists (path-variable convention, 2026-12-20) and are
machine-named (hatch / primo) where a concrete path remains.

mcp_servers:
  - vongola
mcp_tools:
  - cert_status
  - log_counters
  - upstream_health
binaries:
  - nix
  - systemctl
  - vongola
  - vongola-mcp
paths_read:
  - $HOME/.GH/Qompass/vongola (machine: hatch or primo (mirror trees exist on both))
  - /opt/vongola/bin/vongola-mcp (machine: primo)
  - $HOME/MEMORY.md (machine: per-machine binding)
  - $HOME/memory/2026-12-10.md (machine: per-machine binding)
  - $HOME/memory/2026-12-17.md (machine: per-machine binding)
  - $HOME/memory/topics/infrastructure-and-accounts.md (machine: per-machine binding)
  - $HOME/vongola-xff (machine: per-machine binding)
  - $HOME/workspace/bin/primo-ssh (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/mcp-currency-20261103/V1-VONGOLA-REPORT.md (machine: hatch or primo (mirror trees exist on both))
  - $HOME/workspace/vongola-cors-research-20261211/RESEARCH.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_CONFIG_HOME/nvim/lua/ai/mcp/declared_servers.lua (machine: per-machine binding)
  - $XDG_CONFIG_HOME/rose/mcpservers.json5 (machine: per-machine binding)
  - $XDG_CONFIG_HOME/systemd/user/vongola-staging.service (machine: per-machine binding)
  - /opt/vongola (machine: primo)
  - /opt/vongola/ (machine: primo)
  - /opt/vongola/specs/ (machine: primo)
  - /opt/vongola/specs/agent-card.json (machine: primo)
  - /opt/vongola/specs/server.json (machine: primo)
  - /var/lib/vongola/acme/ (machine: unspecified in bundle text)
paths_written:
  - $HOME/.local/bin/vongola (machine: per-machine binding)
  - $HOME/workspace/bunker-front-broadside-20261218/RECORD.md (machine: hatch or primo (mirror trees exist on both))
  - $XDG_CONFIG_HOME/vongola/staging.yaml (machine: per-machine binding)
  - /etc/vongola/vongola.yaml (machine: unspecified in bundle text)
  - /opt/vongola/bin/vongola-mcp (machine: primo)
  - /usr/local/bin/vongola (machine: unspecified in bundle text)
processes_services:
  - loopback service on port 18080 (as named in bundle text)
  - loopback service on port 18443 (as named in bundle text)
  - loopback service on port 19092 (as named in bundle text)
  - vongola-staging.service
sibling_skills:
  - none named in the bundle text
external_services:
  - none named in the bundle text

provenance:
  generated_from: bundle text (text-extracted); skill was EXPLICIT tier in the 2026-12-20 census
  sources: SKILL.md, references/live-census-20261219.md, skill-card.md
  date: 2026-12-20
  verification: distilled from the bundle's existing explicit reference enumeration; checked against it 2026-12-20

provisioning:
  generated: 2026-12-20, skill-flakes tranche, from this map's binaries field
  rows:
    - binary: nix
      provisioned_by: host
      note: the provisioning substrate itself; host-provided
    - binary: systemctl
      provisioned_by: host
      note: host systemd
    - binary: vongola
      provisioned_by: mcp-server
    - binary: vongola-mcp
      provisioned_by: mcp-server
