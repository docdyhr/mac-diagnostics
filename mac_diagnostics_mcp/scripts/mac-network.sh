#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
source "$SCRIPT_DIR/lib-network.sh"

usage() {
  cat <<EOF
mac-network.sh

Test layered network connectivity — default interface/link/IP, ICMP, DNS,
TCP 443, and HTTPS — plus native spoofing/tamper checks: cross-resolver
answer comparison, macOS resolver stack vs direct dig, DHCP vs configured
vs effective DNS, /etc/hosts overrides, proxy configuration, ARP
duplicate-MAC detection, and process-attributed connections. ICMP loss
alone never proves a general outage. Native macOS tools only — third-party
integrations (Little Snitch, KnockKnock, ...) live in mac-network-addons.sh.

Usage:
  $0 [options]

Options:
  --out PATH     Output folder
  --stdout       Print report to stdout when done (used by MCP server)
  -h, --help     Show help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

emit_findings() {
  local report_file="$1"

  val_of() { grep -oE "^$1: .+" "$report_file" | head -1 | cut -d' ' -f2- || true; }

  ips_overlap() {
    local ip
    for ip in $1; do
      if [[ " $2 " == *" $ip "* ]]; then return 0; fi
    done
    return 1
  }

  local net_iface net_link net_ip
  net_iface=$(val_of NET_INTERFACE)
  net_link=$(val_of NET_LINK)
  net_ip=$(val_of NET_IP)
  if [[ "$(val_of NET_ROUTE_FAMILY)" == "inet6" ]]; then
    # Normal on an IPv6-only network; on a dual-stack one it is why IPv4
    # destinations fail while the interface below looks healthy.
    finding INFO network "no IPv4 default route — the default route is IPv6 only (via ${net_iface:-unknown})"
  fi
  if [[ "$net_iface" == "none" ]]; then
    finding WARN network "no default-route interface found — local interface, link, and IP configuration need attention"
  elif [[ "$net_iface" == "unknown" ]]; then
    # The ARP job read the same route: its unread gateway is said here, once.
    if [[ "$(val_of ARP_GATEWAY_IP)" == "unknown" ]]; then
      finding WARN network "default-route interface could not be determined — local link and IP assessment incomplete, and gateway identity was not checked"
    else
      finding WARN network "default-route interface could not be determined — local link and IP assessment incomplete"
    fi
  elif [[ -n "$net_iface" ]]; then
    if [[ "$net_link" == "inactive" ]]; then
      finding WARN network "default-route interface ${net_iface} is inactive — local link is down"
    elif [[ "$net_ip" == "no" ]]; then
      finding WARN network "default-route interface ${net_iface} has no IP address — local IP configuration is unavailable"
    elif [[ "$net_link" == "active" && "$net_ip" == "yes" ]]; then
      finding INFO network "default-route interface ${net_iface} is active and has an IP address"
    elif [[ "$net_link" == "unknown" || "$net_ip" == "unknown" ]]; then
      finding WARN network "interface/link/IP assessment incomplete for ${net_iface} (link ${net_link:-unknown}, IP ${net_ip:-unknown})"
    fi
  fi

  local loss_1111 loss_8888 pct_1111 pct_8888 result_1111 result_8888
  local normalized_ping=0 icmp_unknown_in_primary=0
  result_1111=$(val_of PING_1111_RESULT)
  result_8888=$(val_of PING_8888_RESULT)
  pct_1111=$(val_of PING_1111_LOSS_PCT)
  pct_8888=$(val_of PING_8888_LOSS_PCT)
  [[ "$pct_1111" == "unknown" ]] && pct_1111=""
  [[ "$pct_8888" == "unknown" ]] && pct_8888=""
  if [[ -n "$result_1111" || -n "$result_8888" ]]; then
    normalized_ping=1
  else
    # Legacy fixtures contain report sections but no normalized ping markers.
    loss_1111=$(grep -A12 'Connectivity: ping 1.1.1.1' "$report_file" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
    loss_8888=$(grep -A12 'Connectivity: ping 8.8.8.8' "$report_file" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
    pct_1111=$(echo "$loss_1111" | grep -oE '^[0-9]+' || true)
    pct_8888=$(echo "$loss_8888" | grep -oE '^[0-9]+' || true)
  fi
  if [[ "$normalized_ping" == "1" ]]; then
    if [[ -n "$pct_1111" ]]; then loss_1111="${pct_1111}% packet loss"; pct_1111="${pct_1111%%.*}"; fi
    if [[ -n "$pct_8888" ]]; then loss_8888="${pct_8888}% packet loss"; pct_8888="${pct_8888%%.*}"; fi
    if [[ -z "$result_1111" && -n "$pct_1111" ]]; then
      if [[ "$pct_1111" == "0" ]]; then result_1111=ok; elif [[ "$pct_1111" == "100" ]]; then result_1111=unreachable; else result_1111=loss; fi
    fi
    if [[ -z "$result_8888" && -n "$pct_8888" ]]; then
      if [[ "$pct_8888" == "0" ]]; then result_8888=ok; elif [[ "$pct_8888" == "100" ]]; then result_8888=unreachable; else result_8888=loss; fi
    fi
  fi

  local https_result http_code curl_exit tcp_result https_parse
  local https_in_primary=0 tcp_in_primary=0
  https_result=$(val_of HTTPS_RESULT)
  http_code=$(val_of HTTPS_HTTP_CODE)
  curl_exit=$(val_of HTTPS_CURL_EXIT)
  tcp_result=$(val_of TCP_443_RESULT)
  https_parse=$(val_of HTTPS_PARSE)
  # Read legacy prose only when no normalized HTTPS result is available.
  if [[ -z "$https_result" && -z "$http_code" ]]; then
    http_code=$(grep -oE 'HTTP [0-9]{3}' "$report_file" | grep -oE '[0-9]{3}' | head -1 || true)
    [[ "$http_code" != "000" && -n "$http_code" ]] && https_result=completed
  fi

  if [[ "$pct_1111" == "100" && "$pct_8888" == "100" ]]; then
    if [[ "$https_result" == "completed" && "$http_code" =~ ^[0-9]{3}$ && "$http_code" != "000" ]]; then
      finding INFO network "ICMP unreachable to both 1.1.1.1 and 8.8.8.8, but HTTPS reached apple.com — ICMP filtering, not a general outage"
    elif [[ "$https_result" == "failed" && "$https_parse" == "invalid" ]]; then
      finding WARN network "ICMP unreachable to both ping targets, but HTTPS output was malformed (curl exit ${curl_exit:-unknown}); TCP 443 was ${tcp_result:-not assessed} — general connectivity unconfirmed"
      https_in_primary=1
      [[ "$tcp_result" == "failed" ]] && tcp_in_primary=1
    elif [[ "$https_result" == "failed" && "$tcp_result" == "failed" ]]; then
      finding CRIT network "outbound connectivity failed across layers: ICMP unreachable to both ping targets, TCP apple.com:443 failed, and HTTPS failed (curl exit ${curl_exit:-unknown})"
      https_in_primary=1
      tcp_in_primary=1
    elif [[ "$https_result" == "failed" && "$tcp_result" == "ok" ]]; then
      finding WARN network "ICMP unreachable to both ping targets and HTTPS failed (curl exit ${curl_exit:-unknown}), but TCP apple.com:443 succeeded — DNS, TLS, HTTP, or proxy issue rather than a general outage"
      https_in_primary=1
    elif [[ "$https_result" == "failed" ]]; then
      finding WARN network "ICMP unreachable to both ping targets and HTTPS failed (curl exit ${curl_exit:-unknown}); TCP 443 was ${tcp_result:-not assessed} — general connectivity unconfirmed"
      https_in_primary=1
    elif [[ "$tcp_result" == "failed" ]]; then
      finding WARN network "ICMP unreachable to both ping targets and TCP apple.com:443 failed; HTTPS was not assessed — general connectivity unconfirmed"
      tcp_in_primary=1
    elif [[ "$tcp_result" == "ok" ]]; then
      finding INFO network "ICMP unreachable to both 1.1.1.1 and 8.8.8.8, but TCP apple.com:443 succeeded — ICMP filtering, not a general outage"
    else
      finding WARN network "ICMP unreachable to both 1.1.1.1 and 8.8.8.8; TCP/HTTPS corroboration unavailable — general connectivity unknown"
    fi
  elif [[ ( "$pct_1111" == "0" && "$pct_8888" == "100" ) || ( "$pct_8888" == "0" && "$pct_1111" == "100" ) ]]; then
    # One target perfectly reachable, the other completely dark: that is a
    # filter (firewall, captive network, ISP or VPN policy), not a bad link.
    finding WARN network "one ping target is fully reachable and the other fully blocked (1.1.1.1: ${loss_1111}, 8.8.8.8: ${loss_8888}) — ICMP or route filtering, not link quality"
  elif [[ "$normalized_ping" == "1" && "$result_1111" == "unknown" && "$result_8888" == "unknown" ]]; then
    finding WARN network "ICMP reachability could not be determined for either ping target (empty, denied, localized, malformed, or timed-out output)"
    icmp_unknown_in_primary=1
  elif [[ "$normalized_ping" == "1" && ( "$result_1111" == "unreachable" || "$result_8888" == "unreachable" ) ]]; then
    finding WARN network "ICMP results incomplete or asymmetric (1.1.1.1: ${result_1111:-unknown}, 8.8.8.8: ${result_8888:-unknown}) — general connectivity unconfirmed"
    [[ "$result_1111" == "unknown" || "$result_8888" == "unknown" ]] && icmp_unknown_in_primary=1
  elif [[ "$pct_1111" == "0" && ( -z "$pct_8888" || "$pct_8888" == "0" ) ]]; then
    finding INFO network "ICMP reachability OK (0% packet loss to 1.1.1.1)"
  elif [[ "$pct_8888" == "0" && -z "$pct_1111" ]]; then
    finding INFO network "ICMP reachability OK (0% packet loss to 8.8.8.8)"
  elif [[ -n "$pct_1111" || -n "$pct_8888" ]]; then
    finding --suggest "wifi_quality" WARN network "packet loss detected (${loss_1111:-timeout} to 1.1.1.1, ${loss_8888:-timeout} to 8.8.8.8) — unstable link or upstream route"
  fi
  if [[ "$normalized_ping" == "1" && "$icmp_unknown_in_primary" == "0" && ( "$result_1111" == "unknown" || "$result_8888" == "unknown" ) ]]; then
    finding WARN network "ICMP reachability incomplete (1.1.1.1: ${result_1111:-unknown}, 8.8.8.8: ${result_8888:-unknown})"
  fi

  if [[ "$https_result" == "failed" && "$https_in_primary" == "0" ]]; then
    if [[ "$https_parse" == "invalid" ]]; then
      finding WARN network "HTTPS request to apple.com returned malformed curl output (curl exit ${curl_exit:-unknown}) — transport outcome unconfirmed"
    else
      finding WARN network "HTTPS request to apple.com failed (curl exit ${curl_exit:-unknown}) — inspect DNS, TCP, proxy, and TLS layers"
    fi
  elif [[ "$https_result" == "completed" && "$http_code" =~ ^[0-9]{3}$ && "$http_code" != "000" ]]; then
    if [[ "$http_code" == "200" ]]; then
      finding INFO network "HTTPS request to apple.com succeeded (HTTP 200)"
    else
      finding WARN network "HTTPS request to apple.com returned HTTP ${http_code}"
    fi
  fi

  if [[ "$tcp_result" == "ok" ]]; then
    finding INFO network "TCP connection to apple.com:443 succeeded"
  elif [[ "$tcp_result" == "failed" && "$tcp_in_primary" == "0" ]]; then
    if [[ "$https_result" == "completed" ]]; then
      finding WARN network "TCP probe to apple.com:443 failed although HTTPS succeeded — probe-specific filtering or transient failure"
    else
      finding WARN network "TCP connection to apple.com:443 failed"
    fi
  fi

  if grep -q "can't find apple.com" "$report_file"; then
    finding WARN dns "DNS resolution failed for apple.com on at least one resolver"
  fi

  # --- DNS tamper / spoofing findings (from normalized KEY: lines) ------

  local ans_default ans_1111 ans_stack
  ans_default=$(val_of DNSANS_DEFAULT)
  ans_1111=$(val_of DNSANS_1111)
  ans_stack=$(val_of DNSANS_STACK)

  if [[ -n "$ans_default" && -n "$ans_1111" && "$ans_default" != "none" && "$ans_1111" != "none" ]]; then
    if ips_overlap "$ans_default" "$ans_1111"; then
      finding INFO dns "resolver cross-check OK — default resolver and 1.1.1.1 agree on apple.com"
    else
      finding WARN dns "default resolver and 1.1.1.1 return disjoint IPs for apple.com — possible DNS manipulation (CDN geo-steering can also do this; re-test with a second domain)"
    fi
  fi

  if [[ -n "$ans_stack" && "$ans_stack" != "none" && -n "$ans_default" && "$ans_default" != "none" ]]; then
    if ! ips_overlap "$ans_stack" "$ans_default"; then
      finding WARN dns "macOS resolver stack returns different IPs for apple.com than direct DNS — a DNS profile, /etc/resolver entry, or local DNS proxy (Little Snitch DNS encryption, dnscrypt) is rewriting answers"
    fi
  elif [[ "$ans_stack" == "none" && -n "$ans_default" && "$ans_default" != "none" ]]; then
    finding WARN dns "macOS resolver stack (mDNSResponder) failed to resolve apple.com while direct dig worked"
  fi

  local cfg_svc cfg_manual cfg_dhcp_raw cfg_dhcp cfg_eff known unknown_eff ip ip_base
  cfg_svc=$(val_of DNSCFG_SERVICE)
  cfg_manual=$(val_of DNSCFG_MANUAL)
  cfg_dhcp_raw=$(val_of DNSCFG_DHCP)
  cfg_dhcp="${cfg_dhcp_raw%% (interface *}"
  cfg_eff=$(val_of DNSCFG_EFFECTIVE)

  if [[ -n "$cfg_manual" && "$cfg_manual" != none* && "$cfg_manual" != "unknown" ]]; then
    finding INFO dns "custom DNS servers configured on ${cfg_svc:-active service}: ${cfg_manual}"
  fi
  # Without a default route (or with one that was not read) the service and
  # interface the sources came from are guesses (Wi-Fi, en0): no comparison.
  case "$cfg_dhcp_raw" in
    *"(interface none)"|*"(interface unknown)") cfg_eff="" ;;
  esac
  if [[ -n "$cfg_eff" && "$cfg_eff" != "none" && "$cfg_eff" != "unknown" ]]; then
    known=" ${cfg_manual% } ${cfg_dhcp% } "
    unknown_eff=""
    for ip in $cfg_eff; do
      ip_base="${ip%%\%*}"
      if [[ "$known" != *" $ip "* && "$known" != *" $ip_base "* ]]; then
        unknown_eff="$unknown_eff $ip"
      fi
    done
    # A source that was not read may be where these came from. Manual servers
    # replace the service's DHCP ones, so an unread DHCP source cannot explain
    # a resolver that is not in a manual list.
    if [[ -n "$unknown_eff" && ( "$cfg_manual" == unknown ||
          ( "$cfg_dhcp" == unknown && "$cfg_manual" == none* ) ) ]]; then
      finding INFO dns "effective default resolver(s)${unknown_eff} not matched to a source — the manual or DHCP DNS configuration could not be read"
    elif [[ -n "$unknown_eff" ]]; then
      finding WARN dns "effective default resolver(s)${unknown_eff} match neither manual nor DHCP DNS config — a VPN, profile, or local DNS proxy has taken over DNS"
    else
      finding INFO dns "effective resolvers match manual/DHCP configuration"
    fi
  fi

  local line entry p profiles_count gw_mac gw_ip mac proc sysext_n
  while IFS= read -r line; do
    entry=${line#HOSTS_CUSTOM: }
    [[ "$entry" == "none" ]] && continue
    if grep -qiE 'apple|google|cloudflare|quad9|nextdns|opendns|dns' <<< "$entry"; then
      finding WARN dns "/etc/hosts overrides a well-known domain: ${entry}"
    else
      finding INFO dns "/etc/hosts custom entry: ${entry}"
    fi
  done < <(grep '^HOSTS_CUSTOM: ' "$report_file" || true)

  if grep -q 'PROXY_HTTPEnable:1' "$report_file"; then
    p=$(grep -oE 'PROXY_HTTPProxy:[^ ]+' "$report_file" | head -1 | cut -d: -f2- || true)
    finding WARN network "HTTP proxy is enabled (${p:-see report}) — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_HTTPSEnable:1' "$report_file"; then
    p=$(grep -oE 'PROXY_HTTPSProxy:[^ ]+' "$report_file" | head -1 | cut -d: -f2- || true)
    finding WARN network "HTTPS proxy is enabled (${p:-see report}) — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_SOCKSEnable:1' "$report_file"; then
    finding WARN network "SOCKS proxy is enabled — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_ProxyAutoConfigEnable:1' "$report_file"; then
    p=$(grep -oE 'PROXY_ProxyAutoConfigURLString:[^ ]+' "$report_file" | head -1 | cut -d: -f2- || true)
    finding WARN network "PAC auto-proxy is enabled (${p:-see report}) — review who set it"
  fi
  if grep -q '^PROXY_STATE: unknown' "$report_file"; then
    finding WARN network "system proxy configuration could not be read"
  elif ! grep -qE 'PROXY_(HTTP|HTTPS|SOCKS)Enable:1|PROXY_ProxyAutoConfigEnable:1' "$report_file"; then
    finding INFO network "no system proxy configured"
  fi

  profiles_count=$(grep -oE '^PROFILES_COUNT: [0-9]+' "$report_file" | head -1 | cut -d' ' -f2 || true)
  if [[ -n "$profiles_count" && "$profiles_count" -gt 0 ]]; then
    finding INFO security "${profiles_count} configuration profile(s) installed — review PROFILE_ID lines (profiles can set DNS, proxies, and CAs)"
  fi

  gw_mac=$(val_of ARP_GATEWAY_MAC)
  gw_ip=$(val_of ARP_GATEWAY_IP)
  if [[ "$gw_mac" == "incomplete" ]]; then
    finding WARN network "default gateway ${gw_ip:-?} has not answered ARP (its entry is incomplete) — it may be unreachable on the link; gateway identity was not checked"
  elif [[ "$gw_mac" == "none" ]]; then
    finding INFO network "no ARP entry for default gateway ${gw_ip:-?} (no reply, or nothing sent to it lately) — gateway identity was not checked"
  elif [[ -n "$gw_mac" && "$gw_mac" != "unknown" ]]; then
    finding INFO network "default gateway ${gw_ip:-?} is at MAC ${gw_mac} (compare_last diffs flag gateway changes)"
  fi
  # An unread MAC or table is one finding, so one cause is not two WARNs.
  # An unread gateway (or its MAC) is as unchecked as an unread table.
  local arp_unread="" arp_skipped=""
  if [[ "$gw_mac" == "unknown" ]]; then
    arp_unread="MAC address of default gateway ${gw_ip:-?} could not be read"
    arp_skipped="gateway identity was not checked"
  elif [[ "$gw_ip" == "unknown" && "$net_iface" != "unknown" ]]; then
    # Only when the interface WARN above did not already say so.
    arp_unread="default gateway could not be determined"
    arp_skipped="gateway identity was not checked"
  fi
  if grep -q '^ARP_DUP_MAC: unknown$' "$report_file"; then
    if [[ -n "$arp_unread" ]]; then
      arp_unread="${arp_unread% could not be read} and the ARP table could not be read"
      arp_skipped="gateway identity and duplicate MACs were not checked"
    else
      arp_unread="ARP table could not be read"
      arp_skipped="duplicate MACs (ARP spoofing) were not checked"
    fi
  fi
  if [[ -n "$arp_unread" ]]; then
    finding WARN network "${arp_unread} — ${arp_skipped}"
  fi
  while IFS= read -r line; do
    mac=${line#ARP_DUP_MAC: }
    [[ "$mac" == "none" || "$mac" == "unknown" ]] && continue
    finding WARN network "MAC ${mac} answers for multiple IPs — possible ARP spoofing (or a legitimate multi-IP device)"
  done < <(grep '^ARP_DUP_MAC: ' "$report_file" || true)

  if grep -q '^LISTEN_TCP: unknown$' "$report_file"; then
    if grep -q '^LISTEN_USER: ' "$report_file"; then
      finding INFO network "listening TCP ports could not be read system-wide — only this user's listeners are shown (LISTEN_USER lines)"
    else
      finding INFO network "listening TCP ports could not be read system-wide — and lsof listed none for this user (none, or lsof failed)"
    fi
  fi

  while IFS= read -r line; do
    proc=${line#PORT53_PROC: }
    [[ "$proc" == "none (user level)" ]] && continue
    finding WARN dns "user process '$proc' holds a port-53 socket — it bypasses the system resolver (legit for dev tools; check it is yours)"
  done < <(grep '^PORT53_PROC: ' "$report_file" || true)

  sysext_n=$(grep -oE '^SYSEXT_ACTIVE: [0-9]+' "$report_file" | head -1 | cut -d' ' -f2 || true)
  if [[ -n "$sysext_n" && "$sysext_n" -gt 0 ]]; then
    finding INFO security "${sysext_n} active third-party system extension(s) — see SYSEXT lines (e.g. Little Snitch network/endpoint extensions)"
  fi
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. If both ping targets fail but TCP or HTTPS succeeds:
   -> ICMP is filtered; this is not a general connectivity outage.
2. If ICMP, TCP, and HTTPS all fail:
   -> Outbound failure is corroborated. Check local link/IP, DNS, proxy,
      router/ISP connectivity, or a captive portal.
3. Partial packet loss (>0%):
   -> Run mac-wifi.sh to check signal/SNR if on Wi-Fi, or test Ethernet.
4. DNS tamper findings:
   -> Disjoint resolver answers: re-test a second domain before concluding
      spoofing — CDNs legitimately geo-steer.
   -> Stack vs dig divergence: check System Settings -> Network -> VPN &
      Filters, /etc/resolver/, or a local DNS proxy (Little Snitch, dnscrypt).
5. Proxy / PAC or ARP duplicate MAC warnings:
   -> On untrusted Wi-Fi treat unexpected proxies or duplicate gateway MACs as
      potential MITM and disconnect.
6. ARP table or listening ports "could not be read":
   -> Seen on macOS 27.3 when an ancestor process of this script is an
      ad-hoc-signed program (a uv or Homebrew Python running the MCP server,
      Homebrew's bash when it starts this script, or a terminal or agent
      started by one): macOS then lists no ARP entry and no TCP socket.
      It says nothing about the network. From a shell with no such ancestor,
      try: PATH=/usr/bin:/bin:/usr/sbin:/sbin /bin/bash <this script>

EOF
}

check_findings_fixture
init_report "mac-network" "macOS Network Diagnostic Report"

run --timeout 15 "Network services list" networksetup -listallnetworkservices

run --timeout 15 "Network interfaces (ifconfig summary)" \
  /bin/bash -c "ifconfig | grep -E '^[a-z]|inet |status:|media:'"

# shellcheck disable=SC2016
run --timeout 15 "Active interface details" \
  /bin/bash -c 'networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while read -r svc; do svc="${svc#\*}"; info=$(networksetup -getinfo "$svc" 2>/dev/null || true); echo "--- $svc ---"; echo "$info" | head -12; echo; done'

run --timeout 15 "Routing table" netstat -rn

run --timeout 15 "Network information (scutil --nwi)" \
  /bin/bash -c "scutil --nwi 2>/dev/null || echo 'scutil nwi not available'"

# Keep local interface, link, and IP evidence separate from reachability.
# shellcheck disable=SC2016
run --timeout 15 "Layered connectivity: default interface, link and IP" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    network_default_route
    ifconfig_rc=0
    ifconfig_raw=""
    if [[ "$ROUTE_STATE" == found ]]; then
      ifconfig_raw=$(ifconfig "$ROUTE_INTERFACE" 2>&1) || ifconfig_rc=$?
    fi
    markers=$(network_normalize_interface "$ROUTE_RC" "$ifconfig_rc" "$ROUTE_RAW" "$ifconfig_raw")
    printf "%s\n" "$markers"
    # inet6 means IPv4 has no default route and the interface above is the
    # IPv6 one.
    if [[ "$ROUTE_STATE" == found ]]; then echo "NET_ROUTE_FAMILY: $ROUTE_FAMILY"; fi
    # "none" is an answer (no default route); its link and IP have nothing
    # to describe, so only a named interface can leave them unread.
    if grep -q "^NET_INTERFACE: unknown" <<< "$markers"; then
      echo "CHECK_STATE: unknown default-route interface could not be determined"
    elif ! grep -q "^NET_INTERFACE: none" <<< "$markers" && grep -qE "^NET_(LINK|IP): unknown" <<< "$markers"; then
      echo "CHECK_STATE: unknown link and IP state of the default-route interface could not be determined"
    fi
  ' _ "$SCRIPT_DIR"

run --timeout 15 "DNS configuration (scutil --dns)" scutil --dns

# --- DNS tamper / spoofing checks (native tools only) ---------------------

# shellcheck disable=SC2016
run --timeout 15 "DNS answers: default resolver vs 1.1.1.1 vs macOS stack" \
  /bin/bash -c '
    a=$(dig +short +time=3 +tries=1 apple.com A 2>/dev/null | grep -E "^[0-9.]+$" | sort | tr "\n" " ")
    b=$(dig +short +time=3 +tries=1 apple.com A @1.1.1.1 2>/dev/null | grep -E "^[0-9.]+$" | sort | tr "\n" " ")
    s=$(dscacheutil -q host -a name apple.com 2>/dev/null | awk "/^ip_address:/ {print \$2}" | sort | tr "\n" " ")
    echo "DNSANS_DEFAULT: ${a:-none}"
    echo "DNSANS_1111: ${b:-none}"
    echo "DNSANS_STACK: ${s:-none}"
  '

# Map the default-route interface dynamically to its macOS network service
# (Ethernet, Thunderbolt, iPhone USB, Wi-Fi, ...) instead of assuming "Wi-Fi",
# and compare all nameservers in the primary default `resolver #1` block so
# secondary DHCP resolvers and scoped VPN/Tailscale resolvers don't false-warn.
# shellcheck disable=SC2016
run --timeout 15 "DNS config sources (manual / DHCP / effective)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    # The same reading of the default route as the other jobs (IPv4, then
    # IPv6): no interface from a lookup that did not answer.
    network_default_route
    iface=$ROUTE_INTERFACE
    svc=""
    svc_state=found
    if [[ -n "$iface" ]]; then
      # The service list from a networksetup that failed, or that names no
      # device at all, is not read: the interface may have a service.
      rc=0
      raw=$(networksetup -listnetworkserviceorder 2>/dev/null) || rc=$?
      if (( rc != 0 )) || ! grep -q "Device: " <<< "$raw"; then
        svc_state=unknown
      else
        svc=$(printf "%s\n" "$raw" | awk -v dev="$iface" "
          /^\([0-9]+\) / { sub(/^\([0-9]+\) \*?/, \"\"); cur=\$0 }
          \$0 ~ \"Device: \" dev \"\\\\)\" { print cur; exit }
        ")
        # A tunnel (utun, a VPN) has no network service: nothing is
        # configured for it, and ipconfig does not know it either.
        [[ -z "$svc" ]] && svc_state=none
      fi
    fi
    case "$svc_state" in
      unknown)
        echo "DNSCFG_SERVICE: unknown"
        manual=unknown ;;
      none)
        echo "DNSCFG_SERVICE: none (interface $iface has no network service)"
        manual="none (no network service)" ;;
      *)
        # No default route: Wi-Fi is a guess, and no comparison is made.
        svc="${svc:-Wi-Fi}"
        echo "DNSCFG_SERVICE: $svc"
        rc=0
        raw=$(networksetup -getdnsservers "$svc" 2>/dev/null) || rc=$?
        manual=$(printf "%s\n" "$raw" | network_manual_dns_servers "$rc") ;;
    esac
    echo "DNSCFG_MANUAL: $manual"
    # The DHCPv4, DHCPv6 and router-advertisement (RDNSS) servers are all in
    # getsummary; there is no getv6summary.
    if [[ "$svc_state" == none ]]; then
      dhcp=none
    else
      rc=0
      raw=$(ipconfig getsummary "${iface:-en0}" 2>/dev/null) || rc=$?
      dhcp=$(printf "%s\n" "$raw" | network_dhcp_dns_servers "$rc")
    fi
    # Without an interface the lookups above fell back to Wi-Fi / en0: say
    # whether that is because there is no default route or it was not read.
    echo "DNSCFG_DHCP: $dhcp (interface ${iface:-$ROUTE_STATE})"
    rc=0
    raw=$(scutil --dns 2>/dev/null) || rc=$?
    eff=$(printf "%s\n" "$raw" | network_effective_dns_servers "$rc")
    echo "DNSCFG_EFFECTIVE: $eff"
    unread=""
    if [[ "$ROUTE_STATE" == unknown ]]; then
      unread="default-route interface"
    elif [[ "$ROUTE_STATE" == found ]]; then
      # With no default route the service and interface above are guesses:
      # a failed lookup there says nothing about this network.
      [[ "$manual" == unknown ]] && unread="${unread:+$unread, }manual DNS servers"
      [[ "$dhcp" == unknown ]] && unread="${unread:+$unread, }DHCP DNS servers"
    fi
    [[ "$eff" == unknown ]] && unread="${unread:+$unread, }effective resolvers"
    if [[ -n "$unread" ]]; then
      echo "CHECK_STATE: unknown could not be read: $unread"
    fi
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run --timeout 15 "/etc/hosts non-default entries" \
  /bin/bash -c '
    custom=$(grep -vE "^\s*(#|$)" /etc/hosts 2>/dev/null \
      | grep -vE "^\s*(127\.0\.0\.1[[:space:]]+localhost|255\.255\.255\.255[[:space:]]+broadcasthost|::1[[:space:]]+localhost|fe80::1%lo0[[:space:]]+localhost)" \
      | head -20 || true)
    if [[ -n "$custom" ]]; then
      echo "$custom" | sed "s/^/HOSTS_CUSTOM: /"
    else
      echo "HOSTS_CUSTOM: none"
    fi
  '

# shellcheck disable=SC2016
run --timeout 15 "Effective proxy configuration (scutil --proxy)" \
  /bin/bash -c '
    # scutil prints the proxy dictionary, or "No proxy configuration
    # available" (exit 0) when it could not get one. Only a dictionary is an
    # answer; without proxy keys in it, the answer is "no proxy".
    rc=0
    raw=$(scutil --proxy 2>/dev/null) || rc=$?
    if (( rc != 0 )) || ! grep -q "<dictionary>" <<< "$raw"; then
      echo "PROXY_STATE: unknown"
      echo "CHECK_STATE: unknown proxy configuration could not be read"
      exit 0
    fi
    printf "%s\n" "$raw" | awk "/Enable|Proxy|URL/ {gsub(/ /, \"\"); print \"PROXY_\" \$0}"
  '

# shellcheck disable=SC2016
run --timeout 15 "Configuration profiles" \
  /bin/bash -c '
    out=$(profiles list 2>&1 || true)
    n=$(echo "$out" | grep -c "profileIdentifier" || true)
    echo "PROFILES_COUNT: $n"
    echo "$out" | grep "profileIdentifier" | sed "s/^ */PROFILE_ID: /" | head -20
  '

# shellcheck disable=SC2016
run --timeout 20 "ARP table: gateway identity and duplicate MACs" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh" || exit 1
    # Each tool has its own bound, well inside the job'"'"'s: a hung one is
    # then unread like a failed one, not a timed-out job with no markers.
    network_default_route
    # ARP is IPv4, so only the IPv4 lookup counts here: its gateway, "none"
    # when it answered without one, "unknown" when it did not answer. What
    # the IPv6 lookup said changes none of that.
    gw=""
    if [[ "$ROUTE_V4_STATE" == found ]]; then gw=$ROUTE_GATEWAY; fi
    if [[ "$ROUTE_V4_STATE" == unknown ]]; then no_gw=unknown; else no_gw=none; fi
    echo "ARP_GATEWAY_IP: ${gw:-$no_gw}"
    if [[ "$ROUTE_STATE" == found && "$ROUTE_FAMILY" == inet6 ]]; then
      echo "No IPv4 default route; the default route is IPv6 via $ROUTE_INTERFACE."
    fi
    # Seen on macOS 27.3: a command gets no ARP entries when one of its
    # ancestor processes is an ad-hoc-signed program, such as the uv Python
    # running the MCP server. arp -an lists nothing and exits 0, and arp -n
    # says "no entry" for a gateway that is there. So a table with no address
    # in it is taken as unread when an interface with an IPv4 broadcast
    # address is not reported inactive, or the gateway is on one: the Mac this was found on lists its
    # broadcast and multicast entries there. A Mac whose table really is
    # empty then gets an unknown check, the cheaper of the two mistakes.
    tbl_rc=0
    tbl=$(run_with_timeout 4 arp -an 2>/dev/null) || tbl_rc=$?
    macs=$(printf "%s\n" "$tbl" | grep -oE " at ([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}" || true)
    # ifconfig always lists at least lo0: nothing from it is not "no LAN",
    # and neither is what it printed before it failed.
    ifall_rc=0
    ifall=$(run_with_timeout 3 ifconfig 2>/dev/null) || ifall_rc=$?
    if [[ $ifall_rc -ne 0 ]]; then ifall=""; fi
    # An interface with an IPv4 broadcast address counts unless its status
    # says inactive: one with no status line is not known to be down.
    lan=$(printf "%s\n" "$ifall" | awk "/^[a-z]/ {if (b && s != \"inactive\") n++; b = 0; s = \"\"} /inet [0-9.]+ .*broadcast/ {b = 1} /status: / {s = \$2} END {if (b && s != \"inactive\") n++; print n + 0}" || true)
    # A point-to-point default route (a tunnel) has a gateway and no ARP entry.
    # The interface line counts only from an ifconfig that exited 0.
    p2p="" ifline=""
    if [[ -n "$gw" ]]; then
      if_rc=0
      if_out=$(run_with_timeout 3 ifconfig "$ROUTE_INTERFACE" 2>/dev/null) || if_rc=$?
      if [[ $if_rc -eq 0 ]]; then
        ifline=$(printf "%s\n" "$if_out" | awk "NR == 1" || true)
      fi
      case "$ifline" in
        *POINTOPOINT*) p2p=1 ;;
      esac
    fi
    tbl_unread=""
    if [[ $tbl_rc -ne 0 ]]; then
      tbl_unread=1
    elif [[ -z "$macs" && ( -z "$ifall" || "${lan:-0}" -gt 0 || ( -n "$gw" && -z "$p2p" ) ) ]]; then
      tbl_unread=1
    fi
    mac_unread=""
    if [[ -n "$gw" && -n "$p2p" ]]; then
      echo "Default route is point-to-point ($ROUTE_INTERFACE): its gateway has no ARP entry."
    elif [[ -n "$gw" ]]; then
      # The address counts only from an arp that exited 0. arp saying it has
      # none is an answer only when the table was read and the interface is
      # known not to be point-to-point: "incomplete" (arp exits 0) is a
      # request with no reply, "none" (arp exits 1) is no entry at all: no
      # reply, or nothing sent lately.
      arp_rc=0
      arp_out=$(run_with_timeout 3 arp -n "$gw" 2>/dev/null) || arp_rc=$?
      mac=$(printf "%s\n" "$arp_out" | grep -oE "([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}" | awk "NR == 1" || true)
      absent=""
      if [[ -z "$mac" && -z "$tbl_unread" && -n "$ifline" ]]; then
        case "$arp_rc:$arp_out" in
          0:*"(incomplete)"*) absent=incomplete ;;
          1:*"no entry"*) absent=none ;;
        esac
      fi
      if [[ -n "$mac" && $arp_rc -eq 0 ]]; then
        echo "ARP_GATEWAY_MAC: $mac"
      elif [[ -n "$absent" ]]; then
        echo "ARP_GATEWAY_MAC: $absent"
      else
        echo "ARP_GATEWAY_MAC: unknown"
        mac_unread=1
      fi
    fi
    if [[ -n "$tbl_unread" ]]; then
      echo "ARP_DUP_MAC: unknown"
    else
      dup=$(printf "%s\n" "$macs" \
        | grep -vE " at (ff:ff:ff:ff:ff:ff|1:0:5e:|0?1:0:5e:|33:33:)" \
        | sort | uniq -d | awk "NR <= 5" || true)
      if [[ -n "$dup" ]]; then
        echo "$dup" | sed "s/^ at /ARP_DUP_MAC: /"
      else
        echo "ARP_DUP_MAC: none"
      fi
    fi
    reason=""
    if [[ "$ROUTE_V4_STATE" == unknown ]]; then
      reason="default gateway could not be determined"
    fi
    if [[ -n "$mac_unread" ]]; then
      reason="${reason:+$reason; }gateway MAC could not be read"
    fi
    if [[ -n "$tbl_unread" ]]; then
      reason="${reason:+$reason; }ARP table could not be read"
    fi
    if [[ -n "$reason" ]]; then
      echo "CHECK_STATE: unknown $reason"
    fi
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run --timeout 15 "System extensions" \
  /bin/bash -c '
    n=$(systemextensionsctl list 2>/dev/null | grep -cE "^\*" || true)
    echo "SYSEXT_ACTIVE: $n"
    systemextensionsctl list 2>/dev/null | grep -E "^\*" | head -10 | sed "s/^/SYSEXT: /" || true
  '

# Raw ping output is retained for detail; findings consume only the normalizer's
# markers. A nonzero exit without a valid summary remains unknown.
# shellcheck disable=SC2016
run --timeout 15 "Connectivity: ping 1.1.1.1 (4 packets)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    rc=0
    raw=$(ping -c 4 1.1.1.1 2>&1) || rc=$?
    printf "%s\n" "$raw"
    markers=$(printf "%s\n" "$raw" | network_normalize_ping "$rc" 1111)
    printf "%s\n" "$markers"
    if grep -q "^PING_1111_RESULT: unknown" <<< "$markers"; then
      echo "CHECK_STATE: unknown ICMP result for 1.1.1.1 could not be determined"
    fi
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run --timeout 15 "Connectivity: ping 8.8.8.8 (4 packets)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    rc=0
    raw=$(ping -c 4 8.8.8.8 2>&1) || rc=$?
    printf "%s\n" "$raw"
    markers=$(printf "%s\n" "$raw" | network_normalize_ping "$rc" 8888)
    printf "%s\n" "$markers"
    if grep -q "^PING_8888_RESULT: unknown" <<< "$markers"; then
      echo "CHECK_STATE: unknown ICMP result for 8.8.8.8 could not be determined"
    fi
  ' _ "$SCRIPT_DIR"

# A direct TCP result distinguishes ICMP filtering from a failed HTTPS request.
# The normalized marker is the probe result; the outer command always returns
# zero so a refused connection remains reportable evidence rather than a lost job.
# shellcheck disable=SC2016
run --timeout 15 "TCP connectivity: apple.com 443" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    rc=0
    nc -z -G 5 -w 5 www.apple.com 443 >/dev/null 2>&1 || rc=$?
    network_normalize_tcp "$rc" </dev/null
  ' _ "$SCRIPT_DIR"

run --timeout 15 "DNS resolution: nslookup apple.com (default resolver)" \
  nslookup apple.com

run --timeout 15 "DNS resolution: nslookup apple.com via 1.1.1.1" \
  nslookup apple.com 1.1.1.1

# shellcheck disable=SC2016
run --timeout 15 "Wi-Fi interface summary" \
  /bin/bash -c '
    dev=$(networksetup -listallhardwareports 2>/dev/null | awk "/Hardware Port: Wi-Fi/{getline; print \$2; exit}")
    if [[ -n "$dev" ]]; then
      out=$(ipconfig getsummary "$dev" 2>/dev/null | head -35 || true)
      [[ -z "$out" ]] && out=$(networksetup -getinfo "Wi-Fi" 2>/dev/null || true)
      echo "${out:-Wi-Fi info unavailable}"
    else
      echo "No Wi-Fi interface found"
    fi
  '

# lsof names the owning process of this user's connections; netstat, the
# fallback, lists all of them. Neither listing anything is "none" only from a
# netstat that listed TCP sockets: see the listening-ports job below.
# shellcheck disable=SC2016
run --timeout 15 "Active ESTABLISHED connections (with owning process)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh" || exit 1
    lsof_rc=0
    out=$(run_with_timeout 5 lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null) || lsof_rc=$?
    if [[ -n "$out" ]]; then
      printf "%s\n" "$out" | awk "NR <= 40"
      if [[ $lsof_rc -eq 124 ]]; then
        echo "lsof timed out: the list above may be incomplete."
      fi
      exit 0
    fi
    ns_rc=0
    ns=$(run_with_timeout 6 netstat -an -p tcp 2>/dev/null) || ns_rc=$?
    tcp_rows=$(printf "%s\n" "$ns" | grep -cE "^tcp" || true)
    if [[ $ns_rc -eq 124 ]]; then
      why="netstat timed out"
    elif [[ $ns_rc -ne 0 ]]; then
      why="netstat exited $ns_rc"
    elif [[ "${tcp_rows:-0}" -eq 0 ]]; then
      why="netstat listed no TCP sockets"
    else
      est=$(printf "%s\n" "$ns" | grep -i established | awk "NR <= 30" || true)
      if [[ -n "$est" ]]; then
        echo "$est"
      else
        echo "No established TCP connection."
      fi
      exit 0
    fi
    echo "Established connections could not be read (lsof listed none; $why)."
    echo "CHECK_STATE: unknown established connections could not be read (lsof listed none; $why)"
  ' _ "$SCRIPT_DIR"

# shellcheck disable=SC2016
run --timeout 15 "User processes with port-53 (DNS) sockets" \
  /bin/bash -c '
    # This script runs its own nslookup/dig probes concurrently; their client
    # sockets (and the system resolver) are not a bypass, so exclude them.
    procs=$(lsof -nP -iUDP:53 -iTCP:53 2>/dev/null | awk "NR>1 {print \$1}" | grep -vxE "nslookup|dig|host|mDNSResp.*|lsof" | sort -u | head -10 || true)
    if [[ -n "$procs" ]]; then
      echo "$procs" | sed "s/^/PORT53_PROC: /"
    else
      echo "PORT53_PROC: none (user level)"
    fi
  '

# netstat lists every TCP listener on the Mac, lsof only this user's. Seen on
# macOS 27.3: netstat gets no TCP row at all, with exit 0, when one of its
# ancestor processes is an ad-hoc-signed program (the uv Python running the
# MCP server). A Mac in use is assumed to have TCP sockets open, so no row is
# taken as unread, not as "no listener": the check is unknown and lsof's list
# is shown instead. A Mac with no TCP socket at all gets an unknown check.
# shellcheck disable=SC2016
run --timeout 15 "Listening ports" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
    source "$1/lib-common.sh" || exit 1
    # Bounded inside the job, so a hung netstat still leaves lsof'"'"'s list and
    # the unknown marker.
    rc=0
    out=$(run_with_timeout 6 netstat -an 2>/dev/null) || rc=$?
    tcp_rows=$(printf "%s\n" "$out" | grep -cE "^tcp" || true)
    if [[ $rc -eq 0 && "${tcp_rows:-0}" -gt 0 ]]; then
      listen=$(printf "%s\n" "$out" | grep -E "^tcp.*LISTEN" | sort || true)
      n=0
      if [[ -n "$listen" ]]; then
        echo "$listen" | awk "NR <= 40"
        n=$(printf "%s\n" "$listen" | grep -c "" || true)
      fi
      echo "LISTEN_TCP: $n"
      exit 0
    fi
    if [[ $rc -eq 124 ]]; then
      why="netstat timed out"
    elif [[ $rc -ne 0 ]]; then
      why="netstat exited $rc"
    else
      why="netstat listed no TCP sockets"
    fi
    echo "System-wide listeners could not be read ($why)."
    lsof_rc=0
    lsof_out=$(run_with_timeout 5 lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null) || lsof_rc=$?
    if [[ $lsof_rc -eq 124 ]]; then
      echo "lsof timed out: the list below may be incomplete."
    fi
    user_listen=$(printf "%s\n" "$lsof_out" | awk "NR > 1 {print \$1, \$9}" | sort -u | awk "NR <= 40" || true)
    if [[ -n "$user_listen" ]]; then
      echo "Listeners this user owns (lsof); system services are not in this list:"
      echo "$user_listen" | sed "s/^/LISTEN_USER: /"
    else
      echo "lsof listed no listener for this user either (none, or lsof failed)."
    fi
    echo "LISTEN_TCP: unknown"
    echo "CHECK_STATE: unknown system-wide TCP listeners could not be read ($why)"
  ' _ "$SCRIPT_DIR"

# Preserve timing detail, but normalize transport failure separately from an
# HTTP response. curl's HTTP 000 on failure is not an HTTP server response.
# shellcheck disable=SC2016
run --timeout 15 "HTTPS latency and result (apple.com)" \
  /bin/bash -c '
    # shellcheck source=mac_diagnostics_mcp/scripts/lib-network.sh
    source "$1/lib-network.sh" || exit 1
    rc=0
    out=$(curl -s -o /dev/null -w "HTTP %{http_code} — total %{time_total}s (DNS %{time_namelookup}s, connect %{time_connect}s, SSL %{time_appconnect}s)\n" --max-time 10 https://www.apple.com 2>/dev/null) || rc=$?
    printf "%s\n" "$out"
    printf "%s\n" "$out" | network_normalize_https "$rc"
  ' _ "$SCRIPT_DIR"

collect_jobs
finish_report
