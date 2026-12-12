#!/usr/bin/env bash
set -euo pipefail

# GeoCoin public node firewall profile.
# Public surface: SSH and P2P only. RPC must stay loopback-only.

UFW_BEFORE_RULES="${UFW_BEFORE_RULES:-/etc/ufw/before.rules}"
UFW_BEFORE6_RULES="${UFW_BEFORE6_RULES:-/etc/ufw/before6.rules}"
RPC_DROP_PORTS=(3033 13030 13033)

install_ufw_drop_block() {
  local rules_file="$1"
  local chain="$2"

  if [[ ! -f "$rules_file" ]]; then
    echo "UFW rules file not found: $rules_file" >&2
    return 1
  fi

  local tmp_file
  tmp_file="$(mktemp "${rules_file}.geocoin.XXXXXX")"
  if ! awk -v chain="$chain" -v ports="${RPC_DROP_PORTS[*]}" '
    BEGIN {
      in_block = 0
      in_filter = 0
      inserted = 0
      n = split(ports, port_list, " ")
    }
    /^# BEGIN GEOCOIN RPC DROP$/ { in_block = 1; next }
    /^# END GEOCOIN RPC DROP$/ { in_block = 0; next }
    in_block { next }
    /^[[:space:]]*\*filter[[:space:]]*$/ { in_filter = 1; print; next }
    /^[[:space:]]*\*[a-zA-Z0-9_-]+[[:space:]]*$/ { in_filter = 0; print; next }
    in_filter && /^[[:space:]]*COMMIT[[:space:]]*$/ {
      print "# BEGIN GEOCOIN RPC DROP"
      for (i = 1; i <= n; i++) {
        print "-A " chain " ! -i lo -p tcp --dport " port_list[i] " -j DROP"
      }
      print "# END GEOCOIN RPC DROP"
      print
      in_filter = 0
      inserted = 1
      next
    }
    { print }
    END {
      if (!inserted) {
        exit 1
      }
    }
  ' "$rules_file" > "$tmp_file"; then
    rm -f "$tmp_file"
    echo "Failed to locate *filter COMMIT in $rules_file" >&2
    return 1
  fi

  chmod --reference="$rules_file" "$tmp_file" 2>/dev/null || chmod 0640 "$tmp_file"
  mv -f "$tmp_file" "$rules_file"
}

install_ufw_drop_rules() {
  install_ufw_drop_block "$UFW_BEFORE_RULES" "ufw-before-input"
  if [[ -f "$UFW_BEFORE6_RULES" ]]; then
    install_ufw_drop_block "$UFW_BEFORE6_RULES" "ufw6-before-input"
  fi
}

main() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root" >&2
    exit 1
  fi

  ufw --force reset
  ufw default deny incoming
  ufw default allow outgoing
  ufw allow 22/tcp
  ufw allow 3030/tcp
  ufw deny 3033/tcp
  ufw deny 13030/tcp
  ufw deny 13033/tcp
  ufw --force enable

  # Defense in depth persisted inside UFW before.rules/before6.rules so
  # external RPC stays blocked across reboots and UFW reloads even if a future
  # service accidentally binds 0.0.0.0.
  install_ufw_drop_rules
  ufw reload

  ufw status verbose
  ss -lntp | grep -E '3030|3033|13030|13033' || true

  cat <<'EOF'

Provider security group must also allow only:
- 22/tcp
- 3030/tcp

Provider security group must deny:
- 3033/tcp
- 13030/tcp
- 13033/tcp
- every unrelated public port

If an external TCP connect succeeds on random closed ports, the provider-side
security group is still permissive and must be fixed in the provider control panel.
EOF
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
