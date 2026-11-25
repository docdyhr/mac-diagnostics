#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$(dirname "$0")/lib-findings.sh"

STDOUT_MODE=0
OUTDIR=""

usage() {
  cat <<EOF
mac-network.sh

Test network connectivity, DNS resolution, and interface state, plus
native spoofing/tamper checks: cross-resolver answer comparison, macOS
resolver stack vs direct dig, DHCP vs configured vs effective DNS,
/etc/hosts overrides, proxy configuration, ARP duplicate-MAC detection,
and process-attributed connections. Native macOS tools only — third-party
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

# Resolve the output directory after arg parsing. With --stdout (i.e. when
# the MCP server calls us) default to a temp dir — an agent calling these
# tools repeatedly must not fill the user's Desktop with report folders.
# An explicit --out always wins.
if [[ -z "$OUTDIR" ]]; then
  if [[ "$STDOUT_MODE" -eq 1 ]]; then
    OUTDIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-network.XXXXXX")
  else
    OUTDIR="$HOME/Desktop/mac-network-$(date +%Y%m%d-%H%M%S)"
  fi
fi


mkdir -p "$OUTDIR"
REPORT="$OUTDIR/report.txt"

section() {
  echo
  echo "============================================================"
  echo "$1"
  echo "============================================================"
}

JOBS_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mac-diag-jobs.XXXXXX")
trap 'rm -rf "$JOBS_DIR"' EXIT
JOB_FILES=()
JOB_PIDS=()

# Runs each check concurrently instead of sequentially so total wall time
# is bounded by the slowest single command rather than their sum — 14
# sequential ~30s-bounded checks (ping/nslookup/curl) can add up past the
# MCP client's ~240s call timeout.
run() {
  local title="$1"
  shift

  local timeout_secs=15
  case "$*" in
    *"log show"*|*"pmset -g log"*) timeout_secs=35 ;;
  esac

  local outfile="$JOBS_DIR/${#JOB_FILES[@]}.txt"
  JOB_FILES+=("$outfile")

  echo "Running: $title" >&2
  {
    section "$title"
    echo "\$ $*"
    echo
    timeout "$timeout_secs" "$@" 2>&1 | tail -n 400 || echo "Command timed out or failed: $*"
  } > "$outfile" &
  JOB_PIDS+=("$!")
}

collect_jobs() {
  local pid
  for pid in "${JOB_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
  done
  local f
  for f in "${JOB_FILES[@]}"; do
    cat "$f" >> "$REPORT"
  done
}

echo "Writing report to: $REPORT" >&2

{
  echo "macOS Network Diagnostic Report"
  echo "Generated: $(date)"
  echo "Host: $(hostname)"
  echo "User: $(whoami)"
  echo
  sw_vers
} > "$REPORT"

run "Network services list" networksetup -listallnetworkservices

run "Network interfaces (ifconfig summary)" \
  bash -c "ifconfig | grep -E '^[a-z]|inet |status:|media:'"

run "Active interface details" \
  bash -c "networksetup -listallnetworkservices 2>/dev/null | tail -n +2 | while read svc; do info=\$(networksetup -getinfo \"\$svc\" 2>/dev/null); echo \"--- \$svc ---\"; echo \"\$info\" | head -12; echo; done"

run "Routing table" netstat -rn

run "Network information (scutil --nwi)" \
  bash -c "scutil --nwi 2>/dev/null || echo 'scutil nwi not available'"

run "DNS configuration (scutil --dns)" scutil --dns

# --- DNS tamper / spoofing checks (native tools only) ---------------------

# Cross-resolver comparison: the configured resolver's answer vs a direct
# query to 1.1.1.1. A completely disjoint answer set suggests on-path
# manipulation or a rogue resolver (CDN geo-steering can legitimately
# differ, so only disjoint sets warn). Also capture what the macOS
# resolver stack (mDNSResponder, /etc/resolver, DNS profiles) returns
# via dscacheutil — dig bypasses that stack, so a divergence here means
# something local is rewriting answers.
# shellcheck disable=SC2016
run "DNS answers: default resolver vs 1.1.1.1 vs macOS stack" \
  bash -c '
    a=$(dig +short +time=3 +tries=1 apple.com A 2>/dev/null | grep -E "^[0-9.]+$" | sort | tr "\n" " ")
    b=$(dig +short +time=3 +tries=1 apple.com A @1.1.1.1 2>/dev/null | grep -E "^[0-9.]+$" | sort | tr "\n" " ")
    s=$(dscacheutil -q host -a name apple.com 2>/dev/null | awk "/^ip_address:/ {print \$2}" | sort | tr "\n" " ")
    echo "DNSANS_DEFAULT: ${a:-none}"
    echo "DNSANS_1111: ${b:-none}"
    echo "DNSANS_STACK: ${s:-none}"
  '

# Three sources of DNS config: manual (networksetup), DHCP lease on the
# primary interface (not hardcoded en0 — Wi-Fi may be inactive), and the
# effective resolver list (scutil). Effective resolvers that match neither
# manual nor DHCP config mean a VPN, profile, or local DNS proxy took over.
# shellcheck disable=SC2016
run "DNS config sources (manual / DHCP / effective)" \
  bash -c '
    ns=$(networksetup -getdnsservers Wi-Fi 2>/dev/null | grep -vE "^There aren" | tr "\n" " ")
    echo "DNSCFG_MANUAL: ${ns:-none (DHCP)}"
    iface=$(route -n get default 2>/dev/null | awk "/interface:/ {print \$2; exit}")
    # getsummary prints "domain_name_server (ip_mult): {1.2.3.4 5.6.7.8}" —
    # extract just the IPs.
    dhcp=$(ipconfig getsummary "${iface:-en0}" 2>/dev/null | grep "domain_name_server" | grep -oE "([0-9]{1,3}\.){3}[0-9]{1,3}" | tr "\n" " ")
    echo "DNSCFG_DHCP: ${dhcp:-unknown} (interface ${iface:-unknown})"
    eff=$(scutil --dns 2>/dev/null | awk "/nameserver\[0\]/ {print \$3}" | sort -u | tr "\n" " ")
    echo "DNSCFG_EFFECTIVE: ${eff:-none}"
  '

# /etc/hosts overrides — a classic local redirect vector. Anything beyond
# the macOS defaults is reported.
# shellcheck disable=SC2016
run "/etc/hosts non-default entries" \
  bash -c '
    custom=$(grep -vE "^\s*(#|$)" /etc/hosts 2>/dev/null \
      | grep -vE "^\s*(127\.0\.0\.1[[:space:]]+localhost|255\.255\.255\.255[[:space:]]+broadcasthost|::1[[:space:]]+localhost|fe80::1%lo0[[:space:]]+localhost)" \
      | head -20 || true)
    if [[ -n "$custom" ]]; then
      echo "$custom" | sed "s/^/HOSTS_CUSTOM: /"
    else
      echo "HOSTS_CUSTOM: none"
    fi
  '

# Effective proxy config — an unexpected HTTP/SOCKS proxy or PAC URL is a
# common traffic-interception shape.
# shellcheck disable=SC2016
run "Effective proxy configuration (scutil --proxy)" \
  bash -c 'scutil --proxy 2>/dev/null | awk "/Enable|Proxy|URL/ {gsub(/ /, \"\"); print \"PROXY_\" \$0}"'

# Configuration profiles can silently set DNS, proxies, or certificates.
# shellcheck disable=SC2016
run "Configuration profiles" \
  bash -c '
    out=$(profiles list 2>&1 || true)
    n=$(echo "$out" | grep -c "profileIdentifier" || true)
    echo "PROFILES_COUNT: $n"
    echo "$out" | grep "profileIdentifier" | sed "s/^ */PROFILE_ID: /" | head -20
  '

# ARP table: one MAC answering for several IPs can indicate ARP spoofing;
# the gateway MAC is reported so compare_last diffs catch gateway changes.
# shellcheck disable=SC2016
run "ARP table: gateway identity and duplicate MACs" \
  bash -c '
    gw=$(route -n get default 2>/dev/null | awk "/gateway:/ {print \$2; exit}")
    echo "ARP_GATEWAY_IP: ${gw:-unknown}"
    if [[ -n "$gw" ]]; then
      mac=$(arp -n "$gw" 2>/dev/null | grep -oE "([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}" | head -1)
      echo "ARP_GATEWAY_MAC: ${mac:-unknown}"
    fi
    # Broadcast (ff:ff:...) and IPv4/IPv6 multicast (01:00:5e..., 33:33:...)
    # MACs legitimately map to many IPs — arp -an prints them without
    # leading zeros (1:0:5e:), so match the shortened form too.
    dup=$(arp -an 2>/dev/null | grep -oE " at ([0-9a-f]{1,2}:){5}[0-9a-f]{1,2}" \
      | grep -vE " at (ff:ff:ff:ff:ff:ff|1:0:5e:|0?1:0:5e:|33:33:)" \
      | sort | uniq -d | head -5 || true)
    if [[ -n "$dup" ]]; then
      echo "$dup" | sed "s/^ at /ARP_DUP_MAC: /"
    else
      echo "ARP_DUP_MAC: none"
    fi
  '

# Third-party system extensions (e.g. Little Snitch network/endpoint
# extensions) — inventory only, flags nothing by itself.
# shellcheck disable=SC2016
run "System extensions" \
  bash -c '
    n=$(systemextensionsctl list 2>/dev/null | grep -cE "^\*" || true)
    echo "SYSEXT_ACTIVE: $n"
    systemextensionsctl list 2>/dev/null | grep -E "^\*" | head -10 | sed "s/^/SYSEXT: /" || true
  '

run "Connectivity: ping 1.1.1.1 (4 packets)" \
  ping -c 4 1.1.1.1

run "Connectivity: ping 8.8.8.8 (4 packets)" \
  ping -c 4 8.8.8.8

run "DNS resolution: nslookup apple.com (default resolver)" \
  nslookup apple.com

run "DNS resolution: nslookup apple.com via 1.1.1.1" \
  nslookup apple.com 1.1.1.1

run "Wi-Fi state (airport)" \
  bash -c "AIRPORT='/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport'; if [[ -x \"\$AIRPORT\" ]]; then \"\$AIRPORT\" -I; else networksetup -getinfo 'Wi-Fi' 2>/dev/null || echo 'Wi-Fi info unavailable'; fi"

# lsof attributes each connection to its owning process (netstat can't).
# Note: without sudo this sees only the current user's processes — root
# daemons are invisible here, by design (scripts stay read-only/no-sudo).
run "Active ESTABLISHED connections (with owning process)" \
  bash -c "lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null | head -40 || netstat -an | grep -i established | head -30"

# Processes holding port-53 sockets: on a stock macOS this is only
# mDNSResponder (invisible here as root). Any user process talking DNS
# directly bypasses the system resolver — legit dev tools, but also the
# shape of malware with its own resolver.
# shellcheck disable=SC2016
run "User processes with port-53 (DNS) sockets" \
  bash -c '
    procs=$(lsof -nP -iUDP:53 -iTCP:53 2>/dev/null | awk "NR>1 {print \$1}" | sort -u | head -10 || true)
    if [[ -n "$procs" ]]; then
      echo "$procs" | sed "s/^/PORT53_PROC: /"
    else
      echo "PORT53_PROC: none (user level)"
    fi
  '

run "Listening ports" \
  bash -c "netstat -an | grep -i listen | sort | head -40"

run "HTTP latency test (apple.com)" \
  bash -c "curl -s -o /dev/null -w 'HTTP %{http_code} — total %{time_total}s (DNS %{time_namelookup}s, connect %{time_connect}s, SSL %{time_appconnect}s)\n' --max-time 10 https://www.apple.com || echo 'curl failed'"

collect_jobs

# Machine-readable findings for agent consumers, parsed from the report.
FINDINGS=$(
  section "Machine-readable findings"

  # The packet-loss line sits ~10 lines below the section title (ping
  # output precedes it), so a small -A window silently never matched.
  loss_1111=$(grep -A12 'Connectivity: ping 1.1.1.1' "$REPORT" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
  loss_8888=$(grep -A12 'Connectivity: ping 8.8.8.8' "$REPORT" | grep -oE '[0-9.]+% packet loss' | head -1 || true)
  if [[ "$loss_1111" == "100.0% packet loss" && "$loss_8888" == "100.0% packet loss" ]]; then
    finding CRIT network "no outbound connectivity — 100% packet loss to both 1.1.1.1 and 8.8.8.8"
  elif [[ "$loss_1111" == "0.0% packet loss" ]]; then
    finding INFO network "outbound connectivity OK (0% packet loss to 1.1.1.1)"
  fi

  if grep -q "can't find apple.com" "$REPORT"; then
    finding WARN dns "DNS resolution failed for apple.com on at least one resolver"
  fi

  http_code=$(grep -oE 'HTTP [0-9]{3}' "$REPORT" | grep -oE '[0-9]{3}' | head -1 || true)
  if [[ -n "$http_code" && "$http_code" != "200" ]]; then
    finding WARN network "HTTPS request to apple.com returned HTTP ${http_code}"
  elif [[ "$http_code" == "200" ]]; then
    finding INFO network "HTTPS request to apple.com succeeded (HTTP 200)"
  fi

  # --- DNS tamper / spoofing findings (from normalized KEY: lines) ------

  val_of() { grep -oE "^$1: .+" "$REPORT" | head -1 | cut -d' ' -f2- || true; }

  # True iff two space-separated IP lists share at least one address.
  # NB: no `case` here — bash 3.2 (macOS system bash) mis-parses case
  # statements inside $( ) command substitution.
  ips_overlap() {
    local ip
    for ip in $1; do
      if [[ " $2 " == *" $ip "* ]]; then return 0; fi
    done
    return 1
  }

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

  cfg_manual=$(val_of DNSCFG_MANUAL)
  cfg_dhcp=$(val_of DNSCFG_DHCP)
  cfg_eff=$(val_of DNSCFG_EFFECTIVE)

  if [[ -n "$cfg_manual" && "$cfg_manual" != "none (DHCP)" && "$cfg_manual" != "unknown" ]]; then
    finding INFO dns "custom DNS servers configured on Wi-Fi: ${cfg_manual}"
  fi
  if [[ -n "$cfg_eff" && "$cfg_eff" != "none" && "$cfg_eff" != "unknown" ]]; then
    known=" ${cfg_manual% } ${cfg_dhcp% } "
    unknown_eff=""
    for ip in $cfg_eff; do
      if [[ "$known" != *" $ip "* ]]; then unknown_eff="$unknown_eff $ip"; fi
    done
    if [[ -n "$unknown_eff" ]]; then
      finding WARN dns "effective resolver(s)${unknown_eff} match neither manual nor DHCP DNS config — a VPN, profile, or local DNS proxy has taken over DNS"
    else
      finding INFO dns "effective resolvers match manual/DHCP configuration"
    fi
  fi

  while IFS= read -r line; do
    entry=${line#HOSTS_CUSTOM: }
    [[ "$entry" == "none" ]] && continue
    if echo "$entry" | grep -qiE 'apple|google|cloudflare|quad9|nextdns|opendns|dns'; then
      finding WARN dns "/etc/hosts overrides a well-known domain: ${entry}"
    else
      finding INFO dns "/etc/hosts custom entry: ${entry}"
    fi
  done < <(grep '^HOSTS_CUSTOM: ' "$REPORT" || true)

  if grep -q 'PROXY_HTTPEnable:1' "$REPORT"; then
    p=$(grep -oE 'PROXY_HTTPProxy:[^ ]+' "$REPORT" | head -1 | cut -d: -f2- || true)
    finding WARN network "HTTP proxy is enabled (${p:-see report}) — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_HTTPSEnable:1' "$REPORT"; then
    p=$(grep -oE 'PROXY_HTTPSProxy:[^ ]+' "$REPORT" | head -1 | cut -d: -f2- || true)
    finding WARN network "HTTPS proxy is enabled (${p:-see report}) — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_SOCKSEnable:1' "$REPORT"; then
    finding WARN network "SOCKS proxy is enabled — unexpected proxies intercept traffic"
  fi
  if grep -q 'PROXY_ProxyAutoConfigEnable:1' "$REPORT"; then
    p=$(grep -oE 'PROXY_ProxyAutoConfigURLString:[^ ]+' "$REPORT" | head -1 | cut -d: -f2- || true)
    finding WARN network "PAC auto-proxy is enabled (${p:-see report}) — review who set it"
  fi
  if ! grep -qE 'PROXY_(HTTP|HTTPS|SOCKS)Enable:1|PROXY_ProxyAutoConfigEnable:1' "$REPORT"; then
    finding INFO network "no system proxy configured"
  fi

  profiles_count=$(grep -oE '^PROFILES_COUNT: [0-9]+' "$REPORT" | head -1 | cut -d' ' -f2 || true)
  if [[ -n "$profiles_count" && "$profiles_count" -gt 0 ]]; then
    finding INFO security "${profiles_count} configuration profile(s) installed — review PROFILE_ID lines (profiles can set DNS, proxies, and CAs)"
  fi

  gw_mac=$(val_of ARP_GATEWAY_MAC)
  gw_ip=$(val_of ARP_GATEWAY_IP)
  if [[ -n "$gw_mac" && "$gw_mac" != "unknown" ]]; then
    finding INFO network "default gateway ${gw_ip:-?} is at MAC ${gw_mac} (compare_last diffs flag gateway changes)"
  fi
  while IFS= read -r line; do
    mac=${line#ARP_DUP_MAC: }
    [[ "$mac" == "none" ]] && continue
    finding WARN network "MAC ${mac} answers for multiple IPs — possible ARP spoofing (or a legitimate multi-IP device)"
  done < <(grep '^ARP_DUP_MAC: ' "$REPORT" || true)

  while IFS= read -r line; do
    proc=${line#PORT53_PROC: }
    [[ "$proc" == "none (user level)" ]] && continue
    finding WARN dns "user process '$proc' holds a port-53 socket — it bypasses the system resolver (legit for dev tools; check it is yours)"
  done < <(grep '^PORT53_PROC: ' "$REPORT" || true)

  sysext_n=$(grep -oE '^SYSEXT_ACTIVE: [0-9]+' "$REPORT" | head -1 | cut -d' ' -f2 || true)
  # NB: keep this an if/fi, not `[[ ]] && finding` — as the last command of
  # the $( ) block, a false condition would make the substitution exit 1
  # and set -e would kill the script (happens on machines with no
  # third-party extensions, e.g. CI runners).
  if [[ -n "$sysext_n" && "$sysext_n" -gt 0 ]]; then
    finding INFO security "${sysext_n} active third-party system extension(s) — see SYSEXT lines (e.g. Little Snitch network/endpoint extensions)"
  fi
)
printf '%s
' "$FINDINGS" >> "$REPORT"

cat <<EOF | tee -a "$REPORT" >/dev/null

============================================================
Suggested interpretation
============================================================

1. If ping 1.1.1.1 fails but LAN ping succeeds:
   → Router/ISP connectivity issue, not a Mac problem

2. If pings succeed but nslookup fails:
   → DNS problem — check scutil --dns output for correct resolvers
   Fix: sudo networksetup -setdnsservers Wi-Fi 1.1.1.1 8.8.8.8
   Flush: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder

3. Slow DNS (high time_namelookup in curl test):
   → Slow ISP DNS — switch to 1.1.1.1 or 8.8.8.8

4. VPN routing issues:
   → Look for 0.0.0.0/1 and 128.0.0.0/1 in netstat (split-tunnel vs full-tunnel)
   → Check if VPN is swallowing DNS

5. Many unexpected ESTABLISHED connections:
   lsof -i | grep ESTABLISHED

6. mDNS / Bonjour issues:
   sudo killall -HUP mDNSResponder

7. Wi-Fi dropping:
   → Check airport output for signal strength (RSSI < -80 is weak)
   → Try: sudo ifconfig en0 down && sudo ifconfig en0 up
   → Or: turn Wi-Fi off and on in System Settings

8. DNS tamper findings:
   → Disjoint resolver answers: re-test a second domain (e.g.
     dig +short microsoft.com A vs @1.1.1.1) before concluding spoofing —
     CDNs legitimately geo-steer.
   → Stack vs dig divergence: check System Settings → Network →
     VPN & Filters for a DNS profile, /etc/resolver/ for custom entries,
     or a local DNS proxy (Little Snitch DNS encryption, dnscrypt-proxy).
   → Effective resolvers not matching DHCP/manual: VPN clients commonly
     push their own DNS — check for utun interfaces above.

9. Proxy / PAC warnings:
   → scutil --proxy shows the source; Wi-Fi → Details → Proxies toggles
     them. A proxy you did not configure is a red flag.

10. ARP duplicate MAC / gateway change:
    → On trusted home networks usually benign (multi-IP routers, mesh
      nodes); on public Wi-Fi treat as a possible MITM and disconnect.

EOF

if [[ "$STDOUT_MODE" -eq 1 ]]; then
  cat "$REPORT"
else
  echo "Done."
  echo "Report saved to:"
  echo "$REPORT"
fi
