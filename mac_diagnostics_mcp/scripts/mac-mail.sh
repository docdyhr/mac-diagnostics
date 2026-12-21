#!/bin/bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-findings.sh
source "$SCRIPT_DIR/lib-findings.sh"
# shellcheck source=mac_diagnostics_mcp/scripts/lib-common.sh
source "$SCRIPT_DIR/lib-common.sh"

# mac-mail.sh — why can Mail not reach its servers?
#
# Three independent sources, cross-checked: Mail's own Connection Doctor
# logs (what Mail saw), active probes from this process (what the network
# allows right now), and the local network-filter state (who could be in the
# way). Read-only: it never enables logging and never touches Mail settings
# or the Accounts database.
#
# The logs hold credentials and mail content. Nothing from a log line is ever
# printed: the parser emits host names, ports, timestamps, counts and a
# closed vocabulary of status words and reply codes, nothing else.

DEFAULT_LOG_DIR="$HOME/Library/Containers/com.apple.mail/Data/Library/Logs/Mail"
LOG_DIR=""
HOSTS_ARG=""
PROBE=1
MAX_HOSTS=8
MAX_LOG_FILES=60
MAIL_PORTS="993 143 587 465"
CONTROL_PORT=443
# Independent control: is any outbound TCP possible at all?
CONTROL_HOST="1.1.1.1"
# Every probe is bounded twice: the tool's own connect timeout, and an outer
# kill. A network filter can accept a connection and then hold it open
# forever (nc hung this way during the 2026-12-18 diagnosis).
TCP_CONNECT_SECS=5
TCP_OUTER_SECS=8
TLS_OUTER_SECS=12
DNS_OUTER_SECS=6
# Logs newer than this still describe "now" when probes disagree with them.
FRESH_LOG_MINUTES=15

usage() {
  cat <<EOF
mac-mail.sh

Diagnose Mail server connectivity: parse Mail's Connection Doctor logs
(never connected / TLS failed / login rejected / OK per host and port),
detect a local block (several unrelated providers failing on one port while
other ports work), probe ports 993/143/587/465 plus 443 with hard timeouts,
check TLS handshakes, compare system DNS with 1.1.1.1, and report network
filters (Little Snitch, LuLu, VPN, proxy, stuck system extensions) when
connections fail. Read-only; no log content is ever printed.

Usage:
  $0 [options]

Options:
  --hosts LIST     Comma-separated host[:port] list (default: the hosts in
                   the log file names)
  --log-dir PATH   Folder with Mail connection logs (default: Mail's
                   Connection Doctor log folder)
  --no-probe       Skip the active port/TLS/DNS probes (log analysis only)
  --out PATH       Output folder
  --stdout         Print report to stdout when done (used by MCP server)
  -h, --help       Show help
EOF
}

valid_host() {
  [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$ ]]
}

# --- Active probes (run in a child process: /bin/bash mac-mail.sh --probe-host H)

probe_tcp() {
  local host="$1" port="$2" err rc=0 st
  err=$(run_with_timeout "$TCP_OUTER_SECS" nc -z -G "$TCP_CONNECT_SECS" -w "$TCP_CONNECT_SECS" "$host" "$port" 2>&1 >/dev/null) || rc=$?
  if (( rc == 0 )); then
    st=open
  elif (( rc == 124 || rc > 128 )); then
    st="timeout"
  elif grep -qi 'timed out' <<< "$err"; then
    st="timeout"
  elif grep -qi 'refused' <<< "$err"; then
    st=refused
  elif grep -qiE 'nodename|not known|could not resolve|getaddrinfo' <<< "$err"; then
    st=unresolved
  else
    st=failed
  fi
  echo "MAIL_PROBE|$host|$port|$st"
}

probe_tls() {
  local host="$1" port="$2" out rc=0 ossl=openssl verify proto
  [[ -x /usr/bin/openssl ]] && ossl=/usr/bin/openssl
  local args=(s_client -connect "$host:$port" -servername "$host")
  # System LibreSSL has no -verify_hostname: there only the chain is verified.
  local help
  help=$("$ossl" s_client -help 2>&1 || true)
  if grep -q -- '-verify_hostname' <<< "$help"; then
    args+=(-verify_hostname "$host")
  fi
  [[ "$port" == "587" ]] && args+=(-starttls smtp)
  out=$(run_with_timeout "$TLS_OUTER_SECS" "$ossl" "${args[@]}" </dev/null 2>&1) || rc=$?
  # awk reads all of it: a `| head -1` would SIGPIPE the producer under pipefail.
  verify=$(awk '/^ *Verify return code: *[0-9]/ && !d { sub(/^ *Verify return code: */, ""); sub(/[^0-9].*$/, ""); print; d = 1 }' <<< "$out")
  proto=$(awk '/^ *Protocol *: */ && !d { sub(/^ *Protocol *: */, ""); gsub(/[^A-Za-z0-9.]/, ""); print; d = 1 }' <<< "$out")
  if (( rc == 124 || rc > 128 )); then
    echo "MAIL_TLS|$host|$port|timeout|"
  elif grep -q 'no peer certificate available\|Cipher is (NONE)' <<< "$out"; then
    # s_client prints "Verify return code: 0 (ok)" even when the handshake
    # died before a certificate arrived (seen with LibreSSL 3.3 and OpenSSL 4).
    echo "MAIL_TLS|$host|$port|handshake-failed|"
  elif [[ "$verify" == "0" ]]; then
    echo "MAIL_TLS|$host|$port|ok|${proto:-unknown}"
  elif [[ -n "$verify" ]]; then
    echo "MAIL_TLS|$host|$port|verify-failed|code $verify"
  else
    echo "MAIL_TLS|$host|$port|handshake-failed|"
  fi
}

probe_dns() {
  local host="$1" sys pub
  sys=$( { run_with_timeout "$DNS_OUTER_SECS" dscacheutil -q host -a name "$host" 2>/dev/null || true; } \
    | awk '/^ip_address:/ {print $2}' | sort -u | tr '\n' ' ')
  pub=$( { run_with_timeout "$DNS_OUTER_SECS" dig +short +time=3 +tries=1 "$host" A @1.1.1.1 2>/dev/null || true; } \
    | { grep -E '^[0-9.]+$' || true; } | sort -u | tr '\n' ' ')
  sys="${sys% }"
  pub="${pub% }"
  echo "MAIL_DNS|$host|${sys:-none}|${pub:-none}"
}

probe_host() {
  local host="$1" port tmp
  if ! valid_host "$host"; then
    echo "MAIL_PROBE_INVALID: host rejected"
    return 0
  fi
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/mac-mail-probe.XXXXXX")
  # shellcheck disable=SC2064  # expand now: tmp is local to this function
  trap "rm -rf '$tmp'" EXIT
  for port in $MAIL_PORTS $CONTROL_PORT; do
    probe_tcp "$host" "$port" > "$tmp/tcp-$port" &
  done
  probe_dns "$host" > "$tmp/dns" &
  wait
  for port in $MAIL_PORTS $CONTROL_PORT; do
    cat "$tmp/tcp-$port"
  done
  # TLS only where TCP connected: 993 and 465 are implicit TLS, 587 STARTTLS.
  for port in 993 465 587; do
    if grep -q '|open$' "$tmp/tcp-$port"; then
      probe_tls "$host" "$port" > "$tmp/tls-$port" &
    fi
  done
  wait
  for port in 993 465 587; do
    if [[ -f "$tmp/tls-$port" ]]; then cat "$tmp/tls-$port"; fi
  done
  cat "$tmp/dns"
  return 0
}

# --- Log parsing ---------------------------------------------------------
#
# Connection Doctor log shape (one file per account, "<host>-<UUID>.txt"):
#
#   INITIATING CONNECTION Dec 18 07:29:21.106 host:H -- port:993 -- socket:0x0 -- thread:0x..
#   CONNECTED Dec 18 08:11:35.510 [kCFStream...] -- host:H -- port:993 -- socket:0x7.. -- thread:0x..
#   READ Dec 18 08:11:35.510 [...] -- host:H -- port:993 -- socket:0x7.. -- thread:0x..
#   <server lines>
#   WROTE Dec 18 08:11:35.879 [...] -- host:H -- port:993 -- socket:0x7.. -- thread:0x..
#   <client lines — credentials live here>
#
# INITIATING always carries socket:0x0; the attempt succeeded only if a
# CONNECTED follows on the same thread. Output is one line per host:port:
#
#   MAIL_LOG|host|port|status|accounts|bad_accounts|attempts|failed|trailing_failed|last_ok|last_fail|code
#
# status is the worst current state across that host's account files:
# never-connected > tls-failed > login-rejected > ok. Only the fields above
# are printed — never a content line.
# shellcheck disable=SC2016
MAIL_LOG_AWK='
function monidx(m,   p) {
  p = index("JanFebMarAprMayJunJulAugSepOctNovDec", m)
  return (p > 0 && length(m) == 3) ? (p + 2) / 3 : 0
}
function fld(name,   i, n) {
  n = length(name) + 1
  for (i = 1; i <= NF; i++) if (substr($i, 1, n) == name ":") return substr($i, n + 1)
  return ""
}
function rank(s) {
  return s == "never-connected" ? 4 : s == "tls-failed" ? 3 : s == "login-rejected" ? 2 : 1
}
function sess_status(sk) {
  if (auth[sk] == "rejected") return "login-rejected"
  if (tlsfail[sk] || (starttls[sk] && !posttls[sk])) return "tls-failed"
  if (!nread[sk]) return "tls-failed"
  return "ok"
}
function flush_file(   i, j, ak, hp, failed, trailing, lf, lfk, lo, lok, st, c) {
  for (i = 1; i <= nak; i++) {
    ak = akl[i]; hp = akhp[ak]
    failed = 0; trailing = 0; lf = ""; lfk = ""; lo = ""; lok = ""
    # "Trailing" = failed attempts started after the last CONNECTED, in
    # event order: an abandoned parallel attempt must not outvote a live one.
    for (j = 1; j <= natt[ak]; j++) {
      if (att_res[ak, j]) { lo = att_ts[ak, j]; lok = att_key[ak, j] }
      else {
        failed++; lf = att_ts[ak, j]; lfk = att_key[ak, j]
        if (att_seq[ak, j] > connseq[ak] + 0) trailing++
      }
    }
    c = ""
    if (trailing > 0) st = "never-connected"
    else if (lastsock[ak] != "") { st = sess_status(lastsock[ak]); if (st == "login-rejected") c = code[lastsock[ak]] }
    else st = "ok"
    if (!(hp in A_st)) { hpl[++nhp] = hp; A_st[hp] = "ok" }
    A_acc[hp]++
    if (st != "ok") A_bad[hp]++
    A_att[hp] += natt[ak]; A_failed[hp] += failed; A_trail[hp] += trailing
    if (rank(st) > rank(A_st[hp])) A_st[hp] = st
    if (c != "") A_code[hp] = c
    if (lfk > A_lfk[hp]) { A_lfk[hp] = lfk; A_lf[hp] = lf }
    if (lok > A_lok[hp]) { A_lok[hp] = lok; A_lo[hp] = lo }
  }
  nak = 0
  split("", akl); split("", akhp); split("", natt); split("", att_res); split("", att_ts)
  split("", att_key); split("", att_seq); split("", connseq); split("", pend); split("", lastsock); split("", seen); split("", nread)
  split("", auth); split("", authp); split("", atag); split("", code); split("", starttls)
  split("", posttls); split("", tlsfail)
}
BEGIN {
  nf = split(filter, fa, " ")
  for (i = 1; i <= nf; i++) want[tolower(fa[i])] = 1
  n = split("AUTHENTICATIONFAILED AUTHORIZATIONFAILED UNAVAILABLE EXPIRED PRIVACYREQUIRED CONTACTADMIN NOPERM INUSE LIMIT ALERT", ic, " ")
  for (i = 1; i <= n; i++) imapcodes[ic[i]] = 1
}
FNR == 1 {
  if (NR > 1) flush_file()
  mode = ""
  # "<host>-<UUID>.txt": a header naming any other host does not belong to
  # this account (a fetched message can contain header-shaped lines).
  fhost = ""
  base = FILENAME
  sub(/^.*\//, "", base); sub(/\.txt$/, "", base)
  bl = length(base)
  if (bl > 37 && substr(base, bl - 36, 1) == "-" && substr(base, bl - 35) ~ /^[0-9A-Fa-f-]+$/) {
    fhost = tolower(substr(base, 1, bl - 37))
  }
}
{
  sub(/\r$/, "")
  if (($1 == "READ" || $1 == "WROTE" || $1 == "CONNECTED" || ($1 == "INITIATING" && $2 == "CONNECTION")) \
      && $0 ~ / -- port:[0-9]+ -- socket:0x[0-9a-fA-F]+ -- thread:0x[0-9a-fA-F]+[ \t]*$/) {
    o = ($1 == "INITIATING") ? 3 : 2
    mi = monidx($o); day = $(o + 1); tm = $(o + 2)
    host = tolower(fld("host")); port = fld("port"); sock = fld("socket"); thr = fld("thread")
    mode = ""
    if (mi == 0 || day !~ /^[0-9]+$/ || tm !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) next
    if (host !~ /^[a-z0-9][a-z0-9.-]*$/ || port !~ /^[0-9]+$/) next
    if (fhost == "" || host != fhost) next
    if (nf > 0 && !(host in want)) next
    seq++
    tkey = sprintf("%02d%02d%s", mi, day, substr(tm, 1, 8))
    tdisp = $o " " (day + 0) " " substr(tm, 1, 8)
    if (tkey > newest_key) { newest_key = tkey; newest = tdisp }
    ak = host ":" port
    if (!(ak in akhp)) { akl[++nak] = ak; akhp[ak] = ak }
    sk = sock
    if ($1 == "INITIATING") {
      j = ++natt[ak]
      att_ts[ak, j] = tdisp; att_key[ak, j] = tkey; att_res[ak, j] = 0
      att_seq[ak, j] = seq
      pend[ak, thr] = j
      next
    }
    if ($1 == "CONNECTED") {
      if ((ak, thr) in pend) { j = pend[ak, thr]; delete pend[ak, thr] }
      else { j = ++natt[ak] }
      att_ts[ak, j] = tdisp; att_key[ak, j] = tkey; att_res[ak, j] = 1
      connseq[ak] = seq
      seen[sk] = 1; lastsock[ak] = sk
      nread[sk] = 0; auth[sk] = ""; authp[sk] = 0; atag[sk] = ""; code[sk] = ""
      starttls[sk] = 0; posttls[sk] = 0; tlsfail[sk] = 0
      next
    }
    # READ / WROTE on a socket whose CONNECTED predates the log
    if (!(sk in seen)) {
      seen[sk] = 1; lastsock[ak] = sk
      j = ++natt[ak]; att_ts[ak, j] = tdisp; att_key[ak, j] = tkey; att_res[ak, j] = 1
    }
    mode = $1; first = 1
    # Data arriving on an open session proves the port works now, whatever
    # a parallel attempt started before it did.
    if (mode == "READ") { nread[sk]++; connseq[ak] = seq }
    else if (starttls[sk]) posttls[sk] = 1
    next
  }
  if (mode == "" || $0 == "") next
  if (mode == "WROTE") {
    # Only the first line of a write is a command; later lines are literals
    # (message data, SASL responses) and are never inspected.
    if (first) {
      first = 0
      u1 = toupper($1); u2 = toupper($2)
      if (u1 == "STARTTLS" || u2 == "STARTTLS") { starttls[sk] = 1; posttls[sk] = 0 }
      else if (u1 == "AUTH") { authp[sk] = 1; atag[sk] = "" }
      else if (u2 == "AUTHENTICATE" || u2 == "LOGIN") { authp[sk] = 1; atag[sk] = $1 }
    }
    next
  }
  # READ content
  if (first) {
    first = 0
    if (nread[sk] == 1) {
      if ($0 ~ /^[45][0-9][0-9][ -]/) { auth[sk] = "rejected"; code[sk] = substr($0, 1, 3) }
      else if ($1 == "*" && toupper($2) == "BYE") { auth[sk] = "rejected"; code[sk] = "BYE" }
    }
  }
  if (starttls[sk] && !posttls[sk] && $0 ~ /^[45][0-9][0-9][ -]/) tlsfail[sk] = 1
  if (authp[sk]) {
    if (atag[sk] == "") {
      if ($0 ~ /^235[ -]/) { auth[sk] = "ok"; authp[sk] = 0 }
      else if ($0 ~ /^[45][0-9][0-9][ -]/) {
        c = substr($0, 1, 3)
        if ($2 ~ /^[0-9]\.[0-9]+\.[0-9]+$/) c = c " " $2
        auth[sk] = "rejected"; code[sk] = c; authp[sk] = 0
      }
    } else if ($1 == atag[sk]) {
      r = toupper($2)
      if (r == "OK") auth[sk] = "ok"
      else if (r == "NO" || r == "BAD") {
        c = r
        if (match($0, /\[[A-Z-]+\]/)) {
          rc = substr($0, RSTART + 1, RLENGTH - 2)
          if (rc in imapcodes) c = c " " rc
        }
        auth[sk] = "rejected"; code[sk] = c
      }
      authp[sk] = 0
    }
  }
}
END {
  if (NR > 0) flush_file()
  for (i = 1; i <= nhp; i++) {
    hp = hpl[i]
    split(hp, parts, ":")
    printf "MAIL_LOG|%s|%s|%s|%d|%d|%d|%d|%d|%s|%s|%s\n", parts[1], parts[2], A_st[hp], \
      A_acc[hp], A_bad[hp] + 0, A_att[hp], A_failed[hp] + 0, A_trail[hp] + 0, \
      (A_lo[hp] == "" ? "never" : A_lo[hp]), (A_lf[hp] == "" ? "never" : A_lf[hp]), A_code[hp]
  }
  print "MAIL_LOG_NEWEST: " (newest == "" ? "unknown" : newest)
}
'

# --- Verdicts ------------------------------------------------------------
#
# Reads the MAIL_* marker lines of a report and prints one verdict per line
# ("KIND|field|..."). A host:port is "expected" when Mail's logs use it, the
# caller named it, or the host name says so (imap.* -> 993, smtp.* -> 587 or
# 465): a port no provider offers (143 at Gmail) must not look like a block.
# A probe result beats the log for "now"; the log is what Mail saw earlier.
#
# Probes run as nc/openssl, not as Mail. A per-app filter (Little Snitch,
# LuLu) can hold or deny the probe while Mail connects fine: on first contact
# with a host Little Snitch may hold the connection until its alert is
# answered. So a block seen only by probes, with such a filter active and no
# failed attempt in Mail's own log, is reported as PROBEBLOCK (WARN), never
# as a confirmed BLOCK.
# shellcheck disable=SC2016
MAIL_VERDICT_AWK='
function clean(s) { gsub(/[^A-Za-z0-9 ._:,\/+-]/, "?", s); return s }
# Provider identity for "unrelated providers": the registrable domain, with
# the big providers that use several domains folded together. Hosts that
# resolve to a shared address are merged later (same server, two names).
function regdom(h,   n, a, d) {
  n = split(tolower(h), a, ".")
  if (n <= 2) d = tolower(h)
  else if (length(a[n]) == 2 && a[n - 1] ~ /^(co|com|org|net|ac|gov|edu)$/) d = a[n - 2] "." a[n - 1] "." a[n]
  else d = a[n - 1] "." a[n]
  if (d ~ /^(gmail|googlemail|google)\.com$/) return "google"
  if (d ~ /^(me|icloud|mac|apple)\.com$/) return "apple"
  if (d ~ /^(outlook|office365|hotmail|live|office|microsoft)\.com$/) return "microsoft"
  if (d ~ /^(yahoo|ymail|aol|yahoodns)\.(com|net)$/) return "yahoo"
  return d
}
# Minutes since Jan 1 from "Dec 18 07:53:26" (months as 31 days: only
# differences of minutes to hours matter). -1 if unparseable.
function tmin(d,   a, b, p) {
  if (split(d, a, " ") != 3 || split(a[3], b, ":") != 3) return -1
  p = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[1])
  if (p == 0) return -1
  return (((p + 2) / 3 - 1) * 31 + a[2]) * 1440 + b[1] * 60 + b[2]
}
function add(list, item) { return list == "" ? item : list ", " item }
# "Dec 18 07:53:26" -> "121807:53:26", so "latest" compares correctly.
function tkey(d,   a, p) {
  if (split(d, a, " ") != 3) return ""
  p = index("JanFebMarAprMayJunJulAugSepOctNovDec", a[1])
  return sprintf("%02d%02d%s", (p + 2) / 3, a[2], a[3])
}
function overlap(x, y,   i, n, a, b, m, j) {
  n = split(x, a, " "); m = split(y, b, " ")
  for (i = 1; i <= n; i++) for (j = 1; j <= m; j++) if (a[i] == b[j]) return 1
  return 0
}
# A log entry older than a day is history, not evidence about now. The file
# mtime dates the newest entry; an entry is older by its distance from it.
# Unknown age counts as old: an undated log must not raise CRIT.
function kstale(k,   a, lm, nm) {
  if (age < 0) return 1
  a = age; lm = tmin(lfail[k]); nm = tmin(newest)
  if (lm >= 0 && nm >= lm) a += nm - lm
  return (a > 1440) ? 1 : 0
}
function find(x) { while ((x in par) && par[x] != x) x = par[x]; return x }
BEGIN { FS = "|"; age = -1 }
/^MAIL_LOG_AGE_MIN: [0-9]+$/ { age = substr($0, 19) + 0 }
/^NETFILTER_(LITTLESNITCH|LULU): .*network extension active$/ { perappfilter = 1 }
/^MAIL_LOG_NEWEST: / { newest = substr($0, 18) }
$1 == "MAIL_LOG" && NF >= 11 {
  k = $2 ":" $3
  if (!(k in keyseen)) { keyseen[k] = 1; keys[++nk] = k; khost[k] = $2; kport[k] = $3 }
  lst[k] = $4; lacc[k] = $5; lbad[k] = $6; lfailed[k] = $8 + 0; lfail[k] = $11; lcode[k] = $12
  expect[k] = 1; hostseen[$2] = 1
}
$1 == "MAIL_EXPECT" && NF >= 3 { expect[$2 ":" $3] = 1; hostseen[$2] = 1 }
$1 == "MAIL_PROBE" && NF >= 4 {
  k = $2 ":" $3
  if (!(k in keyseen)) { keyseen[k] = 1; keys[++nk] = k; khost[k] = $2; kport[k] = $3 }
  pst[k] = $4; hostseen[$2] = 1; probed = 1
}
$1 == "MAIL_TLS" && NF >= 4 { tls[$2 ":" $3] = $4; tlsinfo[$2 ":" $3] = $5 }
$1 == "MAIL_DNS" && NF >= 4 { dnsl[++nd] = $2; dsys[$2] = $3; dpub[$2] = $4 }
END {
  # Host-name heuristics for hosts nothing else gave an expected port.
  for (h in hostseen) {
    if (h == "control") continue
    any = 0
    for (k in expect) if (index(k, h ":") == 1) any = 1
    if (any) continue
    if (h ~ /^imap[0-9]*[.-]/) expect[h ":993"] = 1
    else if (h ~ /^smtp[0-9]*[.-]/) {
      # Submission is 587 or 465, rarely both: judge whichever answers, and
      # neither when both are silent (the host may simply offer another).
      if (pst[h ":587"] == "open") expect[h ":587"] = 1
      else if (pst[h ":465"] == "open") expect[h ":465"] = 1
    }
  }
  # Current state of every expected host:port.
  for (i = 1; i <= nk; i++) {
    k = keys[i]; cur[k] = ""; held = 0
    if (k in pst) {
      if (pst[k] == "open") {
        cur[k] = "ok"
        # TCP accepted, then nothing: a filter holding the connection open
        # looks like this, so it counts as blocked, not as an answer.
        if ((k in tls) && tls[k] == "timeout") { cur[k] = "blocked"; held = 1 }
        else if ((k in tls) && tls[k] != "ok") cur[k] = "tls"
        # The port answers, but Mail saw the server refuse it: the log is
        # the only witness of a login or TLS failure inside the session.
        else if ((k in lst) && lst[k] == "login-rejected") cur[k] = "auth"
        else if ((k in lst) && lst[k] == "tls-failed") { cur[k] = "tls"; tlsfromlog[k] = 1 }
      } else if (pst[k] == "unresolved") cur[k] = "dns"
      else cur[k] = "blocked"
      src[k] = held ? "live probe (connection accepted, then held)" : "live probe"
      if ((k in lst) && lst[k] == "never-connected" && cur[k] == "blocked" && !kstale(k)) src[k] = "live probe and Mail log"
    } else if (k in lst) {
      cur[k] = lst[k] == "never-connected" ? "blocked" : lst[k] == "tls-failed" ? "tls" : lst[k] == "login-rejected" ? "auth" : "ok"
      src[k] = "Mail log"
    }
    if ((cur[k] == "ok" || ((k in pst) && pst[k] == "open" && !held)) && !(kport[k] in okport)) {
      okport[kport[k]] = 1; okl[++nokp] = kport[k]
    }
    if (cur[k] == "ok" && (k in expect)) okonport[kport[k]] = 1
  }
  # Two names on one address are one server, whatever their domains say.
  for (i = 1; i <= nd; i++) for (j = i + 1; j <= nd; j++) {
    # Both resolvers must agree where they both answer: a local resolver
    # that sinkholes every name to one address does not make them one server.
    if (dsys[dnsl[i]] == "none" || !overlap(dsys[dnsl[i]], dsys[dnsl[j]])) continue
    if (dpub[dnsl[i]] != "none" && dpub[dnsl[j]] != "none" && !overlap(dpub[dnsl[i]], dpub[dnsl[j]])) continue
    ga = find(regdom(dnsl[i])); gb = find(regdom(dnsl[j]))
    if (ga != gb) par[ga] = gb
  }
  for (i = 1; i <= nk; i++) {
    k = keys[i]
    if (!(k in expect) || khost[k] == "control") continue
    p = kport[k]
    if (!(p in portseen)) { portseen[p] = 1; portl[++np] = p }
    if (cur[k] == "blocked") {
      d = find(regdom(khost[k]))
      if (!((p, d) in domseen)) { domseen[p, d] = 1; ndom[p]++ }
      bhosts[p] = add(bhosts[p], khost[k])
      if (src[k] == "Mail log") bsrc[p] = "Mail log"
      else if (bsrc[p] == "") bsrc[p] = "live probe"
      if (src[k] == "live probe (connection accepted, then held)") bsrc[p] = src[k]
      if ((k in lst) && lst[k] == "never-connected" && !kstale(k)) { corroborated[p] = 1; if (src[k] != "Mail log") bsrc[p] = "live probe and Mail log" }
      if (src[k] == "Mail log") logonly[p] = 1
      if ((k in lst) && lst[k] == "never-connected" && lfail[k] != "never" && tkey(lfail[k]) > tkey(blast[p])) blast[p] = lfail[k]
    } else if (cur[k] == "ok") {
      nok++; oklist = add(oklist, k)
      # Earlier failures that have since cleared.
      if ((k in lst) && (lst[k] == "never-connected" || lfailed[k] > 0)) {
        # Fresh means the last failure of this very host is recent, not merely
        # that some other account file was written recently.
        lm = tmin(lfail[k]); nm = tmin(newest)
        if ((k in pst) && lst[k] == "never-connected" && age >= 0 && age <= fresh \
            && lm >= 0 && nm >= 0 && nm - lm >= 0 && nm - lm <= fresh) {
          perapp = add(perapp, k)
        } else {
          d = find(regdom(khost[k]))
          if (lst[k] == "never-connected") rprobe[p] = 1
          if (!((p, d) in rdomseen)) { rdomseen[p, d] = 1; rdom[p]++ }
          rhosts[p] = add(rhosts[p], khost[k])
          if (lfail[k] != "never" && tkey(lfail[k]) > tkey(rlast[p])) rlast[p] = lfail[k]
        }
      }
    } else if (cur[k] == "tls") {
      if ((k in tls) && !(k in tlsfromlog)) print "TLS|" clean(k) "|" clean(tls[k] (tlsinfo[k] == "" ? "" : " " tlsinfo[k])) "|live probe"
      else print "TLS|" clean(k) "|no TLS session or server greeting after connecting|Mail log"
      failing = 1
    } else if (cur[k] == "auth") {
      print "AUTH|" clean(k) "|" clean(lcode[k] == "" ? "no reply code" : lcode[k]) "|" (lbad[k] + 0) "|" (lacc[k] + 0)
    } else if (cur[k] == "dns") {
      print "DNSFAIL|" clean(khost[k])
      failing = 1
    }
  }
  for (i = 1; i <= np; i++) {
    p = portl[i]
    probeonly = (perappfilter && !corroborated[p] && !logonly[p]) ? 1 : 0
    others = ""
    for (j = 1; j <= nokp; j++) if (okl[j] != p) others = add(others, okl[j])
    if (ndom[p] >= 1 && nokp == 0 && probed) {
      # Nothing answers anywhere: not a port problem.
      alldown = add(alldown, bhosts[p])
      failing = 1
    } else if (ndom[p] >= 2 && okonport[p]) {
      # Some providers get through on this very port: the port is not blocked.
      print "SINGLE|" p "|" clean(bhosts[p]) "|" bsrc[p] "|" clean(blast[p]) "|" probeonly
      failing = 1
    } else if (ndom[p] >= 2 && others == "") {
      print "PORTONLY|" p "|" clean(bhosts[p]) "|" bsrc[p]
      failing = 1
    } else if (ndom[p] >= 2) {
      if (probeonly) print "PROBEBLOCK|" p "|" clean(bhosts[p]) "|" clean(others)
      else if (logonly[p] && !corroborated[p]) print "STALEBLOCK|" p "|" clean(bhosts[p]) "|" clean(others) "|" clean(blast[p])
      else print "BLOCK|" p "|" clean(bhosts[p]) "|" clean(others) "|" bsrc[p] "|" clean(blast[p])
      failing = 1
    } else if (ndom[p] == 1 && nokp == 0) {
      print "LONE|" p "|" clean(bhosts[p]) "|" bsrc[p] "|" clean(blast[p])
      failing = 1
    } else if (ndom[p] == 1) {
      print "SINGLE|" p "|" clean(bhosts[p]) "|" bsrc[p] "|" clean(blast[p]) "|" probeonly
      failing = 1
    }
    if (rdom[p] >= 1) print "RECOVERED|" p "|" clean(rhosts[p]) "|" rdom[p] "|" clean(rlast[p]) "|" (rprobe[p] + 0)
  }
  if (alldown != "") print "ALLDOWN|" clean(alldown)
  if (perapp != "") { print "PERAPP|" clean(perapp) "|" (perappfilter + 0); failing = 1 }
  if (nok > 0) print "OK|" nok "|" clean(oklist)
  # A probed host with no expected port (bare name, no log, no imap./smtp.
  # prefix) cannot be judged: report what answered. The full matrix is in
  # the report for every host.
  for (i = 1; i <= nk; i++) {
    h = khost[keys[i]]
    if (h == "control" || (h in portsdone)) continue
    portsdone[h] = 1
    o = ""; c = ""; judged = 0
    for (j = 1; j <= nk; j++) {
      k = keys[j]
      if (khost[k] != h) continue
      if (k in expect) judged = 1
      if (!(k in pst)) continue
      if (pst[k] == "open") o = add(o, kport[k]); else c = add(c, kport[k])
    }
    if (!judged && (o != "" || c != "")) print "PORTS|" clean(h) "|" (o == "" ? "none" : o) "|" (c == "" ? "none" : c)
  }
  differ = ""
  for (i = 1; i <= nd; i++) {
    h = dnsl[i]
    if (dsys[h] == "none" && dpub[h] == "none") print "DNS|" clean(h) "|none"
    else if (dsys[h] == "none") print "DNS|" clean(h) "|sysfail"
    else if (dpub[h] == "none") pubfail = add(pubfail, h)
    else if (!overlap(dsys[h], dpub[h])) {
      bad = 0
      for (k in tls) if (index(k, h ":") == 1 && tls[k] == "verify-failed") bad = 1
      if (bad) print "DNS|" clean(h) "|differ-tls|" clean(dsys[h]) "|" clean(dpub[h])
      else differ = add(differ, h)
    }
  }
  if (pubfail != "") print "DNS|" clean(pubfail) "|pubfail"
  if (differ != "") print "DNS|" clean(differ) "|differ"
  if (failing) print "FAILING"
}
'

emit_findings() {
  local report_file="$1"
  local state dir files age newest verdicts
  state=$(get_metric_val MAIL_LOG_STATE "$report_file")
  dir=$(sanitize_finding_text "$(get_metric_val MAIL_LOG_DIR "$report_file")")
  files=$(get_metric_int MAIL_LOG_FILES "$report_file")
  age=$(get_metric_int MAIL_LOG_AGE_MIN "$report_file")
  newest=$(sanitize_finding_text "$(get_metric_val MAIL_LOG_NEWEST "$report_file")")

  case "$state" in
    missing|empty)
      finding INFO mail "no Mail connection logs in ${dir:-the log folder} — to record them open Mail, choose Window > Connection Doctor, tick Log Connection Activity, reproduce the problem and run this again; untick it afterwards (the logs hold credentials and mail content)" ;;
    unreadable)
      finding INFO mail "could not read ${dir:-the log folder} (permission denied, or a macOS privacy prompt went unanswered) — allow the app running this server to access it, or pass log_dir" ;;
    ok)
      if [[ "$age" =~ ^[0-9]+$ ]] && (( age > 1440 )); then
        finding INFO mail "the newest Mail connection log is $(( age / 60 )) hours old (last entry ${newest:-unknown}) — log findings describe that time, probes describe now"
      fi ;;
  esac

  if grep -q '^MAIL_LOG_PARSE: failed' "$report_file"; then
    finding WARN mail "the Mail connection logs could not be analysed (the parser failed or hit its time limit — very large logs, or a file changed mid-read); log findings are missing from this run"
  fi

  if grep -q '^MAIL_HOSTS_TRUNCATED: ' "$report_file"; then
    finding INFO mail "only the first ${MAX_HOSTS} hosts were probed — pass hosts to choose which"
  fi

  verdicts=$(awk -v fresh="$FRESH_LOG_MINUTES" "$MAIL_VERDICT_AWK" "$report_file")

  local kind a b c d e failing=0 when
  while IFS='|' read -r kind a b c d e; do
    case "$kind" in
      BLOCK)
        when=""
        [[ -n "$e" ]] && when="; last failed attempt ${e}"
        finding --suggest "check_network_addons" CRIT mail "local block on port ${a} — check network filter / firewall, not provider or DNS (unrelated providers all fail on ${a}: ${b}; other ports answer: ${c}; source: ${d}${when})" ;;
      STALEBLOCK)
        finding --suggest "check_network_addons" WARN mail "local block on port ${a} as of ${d:-the last log entry}, more than a day ago: unrelated providers all failed on ${a} (${b}) while other ports answered (${c}) — the log is old, so run with probe=true to see whether it still holds" ;;
      PORTONLY)
        finding --suggest "check_network_addons" WARN mail "unrelated providers all fail on port ${a} (${b}) and no other mail port was checked — probably a local block on ${a}; run with probe=true to compare against other ports (source: ${c})" ;;
      ALLDOWN)
        finding --suggest "investigate_network" WARN mail "every mail connection checked fails and nothing else answers (${a}) — a general connectivity problem, not a single blocked port" ;;
      PROBEBLOCK)
        finding --suggest "check_network_addons" WARN mail "probes to unrelated providers fail on port ${a} (${b}) while other ports answer (${c}), but Mail's log shows no failed attempt and a per-app network filter is active — it is probably holding or denying this tool's probe (nc), not Mail; answer or allow it in the filter and run again" ;;
      SINGLE)
        when=""
        [[ -n "$d" ]] && when="; last failed attempt ${d}"
        if [[ "$e" == "1" ]]; then
          finding WARN mail "probe to ${b} fails on port ${a} while other connections work, but Mail's log shows no failed attempt and a per-app network filter is active — the filter may be holding this tool's probe (nc) rather than Mail"
        else
          finding WARN mail "${b} does not connect on port ${a} while other mail connections work — check that provider's status and the account's server settings (source: ${c}${when})"
        fi ;;
      LONE)
        finding WARN mail "${b} does not connect on port ${a} and no other mail connection was checked (source: ${c}; last failed attempt ${d:-unknown}) — run with probe=true to tell a blocked port from a provider or network problem" ;;
      TLS)
        finding WARN mail "TLS failed for ${a}: ${b} (source: ${c})" ;;
      AUTH)
        finding WARN mail "login rejected by ${a} (${b}) for ${c} of ${d} account(s) — the server is reachable; re-enter the password or app password, or sign in again in Internet Accounts" ;;
      DNSFAIL)
        finding --suggest "investigate_network" WARN dns "${a} does not resolve — name resolution, not the mail port, is failing" ;;
      PERAPP)
        if [[ "$b" == "1" ]]; then
          finding --suggest "check_network_addons" WARN mail "Mail's own log shows ${a} failing within the last ${FRESH_LOG_MINUTES} minutes while this tool's probes connect — a per-app rule in the active network filter is probably denying Mail"
        else
          finding --suggest "check_network_addons" WARN mail "Mail's own log shows ${a} failing within the last ${FRESH_LOG_MINUTES} minutes while this tool's probes connect — something on this Mac treats Mail differently from the probes"
        fi ;;
      RECOVERED)
        when="and connected again afterwards"
        [[ "$e" == "1" ]] && when="and this tool's probes connect now (Mail's log shows no later success — if Mail is still offline, take the accounts online or look for a per-app rule)"
        if (( c >= 2 )); then
          finding INFO mail "earlier local-block pattern on port ${a}: ${c} unrelated providers failed (${b}; last failed attempt ${d:-unknown}) ${when}"
        else
          finding INFO mail "${b} had failed connection attempts on port ${a} (last ${d:-unknown}) ${when}"
        fi ;;
      OK)
        finding INFO mail "${a} mail server connection(s) OK: ${b}" ;;
      PORTS)
        finding INFO mail "${a} probe: open ports ${b}; no answer on ${c} (no expected mail port known for this host, so nothing is judged)" ;;
      DNS)
        case "$b" in
          none) finding WARN dns "${a} resolves on neither the system resolver nor 1.1.1.1" ;;
          sysfail) finding --suggest "investigate_network" WARN dns "the system resolver cannot resolve ${a} but 1.1.1.1 can — local DNS is broken or filtered" ;;
          pubfail) finding INFO dns "1.1.1.1 gave no answer for ${a} (the system resolver did) — outbound DNS to 1.1.1.1 may be filtered" ;;
          differ) finding INFO dns "system resolver and 1.1.1.1 return different addresses for ${a} — usual for load-balanced mail hosts; the addresses are in the report" ;;
          differ-tls) finding --suggest "investigate_network" WARN dns "system resolver and 1.1.1.1 disagree on ${a} (${c} vs ${d}) and its TLS certificate did not verify — possible DNS manipulation" ;;
        esac ;;
      FAILING) failing=1 ;;
    esac
  done <<< "$verdicts"

  if [[ "$state" == "ok" && -z "$verdicts" ]] && ! grep -q '^MAIL_LOG_PARSE: failed' "$report_file"; then
    finding INFO mail "${files:-0} Mail connection log file(s) read, but none held a connection attempt for the selected hosts"
  fi

  # A run that checked no server must say so: with only INFO findings about
  # the logs it reads as a pass. Server results are MAIL_LOG events and
  # MAIL_PROBE lines for a host (the control probe tests no mail server).
  local checked hosts probes
  checked=$(awk -F'|' '($1 == "MAIL_LOG" || $1 == "MAIL_PROBE") && $2 != "control" { n++ } END { print n + 0 }' "$report_file")
  hosts=$(get_metric_val MAIL_HOSTS "$report_file")
  probes=$(get_metric_val MAIL_PROBES "$report_file")
  if [[ "$checked" == "0" ]]; then
    if [[ -z "$hosts" || "$hosts" == "none" ]]; then
      if [[ "$probes" == "off" ]]; then
        finding --suggest "investigate_mail(hosts, probe=true)" WARN mail "no mail server was checked in this run: no hosts were passed, none came from the Mail logs, and probes were off — pass hosts (host or host:port) with probe=true to probe the servers Mail uses"
      else
        finding --suggest "investigate_mail(hosts)" WARN mail "no mail server was checked in this run: no hosts were passed and none came from the Mail logs — pass hosts (host or host:port) to probe the servers Mail uses"
      fi
    elif [[ "$probes" == "off" ]]; then
      if grep -q '^MAIL_LOG_PARSE: failed' "$report_file"; then
        finding --suggest "investigate_mail(probe=true)" WARN mail "no mail server was checked in this run: the logs could not be analysed and probes were off — run with probe=true"
      else
        finding --suggest "investigate_mail(probe=true)" WARN mail "no mail server was checked in this run: probes were off and the logs held no connection attempt for the selected hosts — run with probe=true"
      fi
    else
      finding WARN mail "no mail server was checked in this run: the probes returned no result (they may have hit their time limit) — the report has the details"
    fi
  fi

  # Who could be in the way — only worth the noise when something fails.
  if (( failing == 1 )); then
    local ls lulu vpn proxy suspects=0
    ls=$(sanitize_finding_text "$(get_metric_val NETFILTER_LITTLESNITCH "$report_file")")
    lulu=$(sanitize_finding_text "$(get_metric_val NETFILTER_LULU "$report_file")")
    vpn=$(get_metric_int NETFILTER_VPN "$report_file")
    proxy=$(sanitize_finding_text "$(get_metric_val NETFILTER_PROXY "$report_file")")
    if [[ -n "$ls" && "$ls" != "absent" ]]; then
      finding INFO network "Little Snitch ${ls} — review its rules and silent-mode denials for Mail and the failing port"
      suspects=1
    fi
    if [[ -n "$lulu" && "$lulu" != "absent" ]]; then
      finding INFO network "LuLu ${lulu} — review its rules for Mail"
      suspects=1
    fi
    if [[ "$vpn" =~ ^[0-9]+$ ]] && (( vpn > 0 )); then
      finding INFO network "${vpn} VPN connection(s) active — VPNs often filter mail ports; retry with it disconnected"
      suspects=1
    fi
    if [[ -n "$proxy" && "$proxy" != "none" ]]; then
      finding INFO network "system proxy configured (${proxy}) — see investigate_network for who set it"
      suspects=1
    fi
    if grep -qE '^SYSEXT_(PENDING|DUP)\|' "$report_file"; then
      suspects=1
    fi
    emit_sysext_findings "$report_file" "check_network_addons"
    if (( suspects == 0 )) && grep -q '^NETFILTER_CHECKED: yes' "$report_file"; then
      finding INFO network "no third-party network filter, VPN, proxy or stuck system extension found on this Mac — look at the router or the network's firewall next"
    fi
  fi
  return 0
}

print_interpretation() {
  cat <<EOF

============================================================
Suggested interpretation
============================================================

1. "local block on port N": several unrelated providers fail on one port
   while other ports work. No provider outage or DNS fault looks like that —
   something on this Mac or this network is filtering the port. Check
   Little Snitch / LuLu rules, VPN, and stuck system extensions first.
2. One provider failing alone: check that provider's status page and the
   account's server settings in Mail > Settings > Accounts.
3. Login rejected: the network is fine. Re-enter the password or app
   password, or sign in again in System Settings > Internet Accounts.
4. A system extension "waiting to uninstall on reboot": restart the Mac.
5. Turn Connection Doctor logging off again when you are done — the logs
   contain credentials and mail content.

EOF
}

# --- Network filter markers (function: called directly, not through run) --

netfilter_markers() {
  local sysext v st n flags
  sysext=$(sysext_markers)
  echo "NETFILTER_CHECKED: yes"

  if [[ -d "/Applications/Little Snitch.app" ]]; then
    v=$(run_with_timeout 4 defaults read "/Applications/Little Snitch.app/Contents/Info" CFBundleShortVersionString 2>/dev/null | tr -cd 'A-Za-z0-9._-' || true)
    v="${v:-unknown}"
    if grep -q '^SYSEXT_ITEM|at\.obdev\.littlesnitch\.networkextension|.*|activated enabled$' <<< "$sysext"; then
      st="network extension active"
    else
      st="network extension not active"
    fi
    echo "NETFILTER_LITTLESNITCH: $v, $st"
  else
    echo "NETFILTER_LITTLESNITCH: absent"
  fi

  if [[ -d "/Applications/LuLu.app" ]]; then
    v=$(run_with_timeout 4 defaults read "/Applications/LuLu.app/Contents/Info" CFBundleShortVersionString 2>/dev/null | tr -cd 'A-Za-z0-9._-' || true)
    v="${v:-unknown}"
    if grep -q '^SYSEXT_ITEM|com\.objective-see\.lulu\.extension|.*|activated enabled$' <<< "$sysext"; then
      st="network extension active"
    else
      st="network extension not active"
    fi
    echo "NETFILTER_LULU: $v, $st"
  else
    echo "NETFILTER_LULU: absent"
  fi

  n=$( { run_with_timeout 4 scutil --nc list 2>/dev/null || true; } | grep -c '(Connected)' || true)
  echo "NETFILTER_VPN: ${n:-0}"

  flags=$( { run_with_timeout 4 scutil --proxy 2>/dev/null || true; } | awk '
    /HTTPEnable : 1/ { f = f " http" }
    /HTTPSEnable : 1/ { f = f " https" }
    /SOCKSEnable : 1/ { f = f " socks" }
    /ProxyAutoConfigEnable : 1/ { f = f " pac" }
    END { sub(/^ /, "", f); print f }')
  echo "NETFILTER_PROXY: ${flags:-none}"

  printf '%s\n' "$sysext"
}

# --- Entry points ---------------------------------------------------------

if [[ "${1:-}" == "--probe-host" ]]; then
  probe_host "${2:-}"
  exit 0
fi
if [[ "${1:-}" == "--probe-control" ]]; then
  # One line, renamed so it can never be mistaken for a mail host.
  probe_tcp "$CONTROL_HOST" "$CONTROL_PORT" | sed "s/^MAIL_PROBE|[^|]*|/MAIL_PROBE|control|/"
  exit 0
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) OUTDIR="$2"; shift 2 ;;
    --stdout) STDOUT_MODE=1; shift ;;
    --hosts) HOSTS_ARG="$2"; shift 2 ;;
    --log-dir) LOG_DIR="$2"; shift 2 ;;
    --no-probe) PROBE=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1"; usage; exit 1 ;;
  esac
done

check_findings_fixture

[[ -z "$LOG_DIR" ]] && LOG_DIR="$DEFAULT_LOG_DIR"
# shellcheck disable=SC2088  # a literal "~/" typed by the caller
[[ "$LOG_DIR" == "~/"* ]] && LOG_DIR="$HOME/${LOG_DIR#\~/}"
# Absolute, so awk can never read a file operand as a var=value assignment.
[[ "$LOG_DIR" != /* ]] && LOG_DIR="$PWD/$LOG_DIR"
LOG_DIR_DISPLAY="$LOG_DIR"
# shellcheck disable=SC2088  # display form only, never expanded
[[ "$LOG_DIR" == "$HOME"/* ]] && LOG_DIR_DISPLAY="~/${LOG_DIR#"$HOME"/}"

# Hosts named by the caller: host[:port], comma-separated.
HOSTS=()
EXPECT_LINES=()
HOSTS_INVALID=0
add_host() {
  local h="$1" x
  if ((${#HOSTS[@]} > 0)); then
    for x in "${HOSTS[@]}"; do
      if [[ "$x" == "$h" ]]; then return 0; fi
    done
  fi
  HOSTS+=("$h")
}
if [[ -n "$HOSTS_ARG" ]]; then
  IFS=',' read -r -a _raw_hosts <<< "$HOSTS_ARG"
  for _entry in "${_raw_hosts[@]}"; do
    # Trim surrounding blanks only: a space inside a name is an error.
    _entry="${_entry#"${_entry%%[![:space:]]*}"}"
    _entry="${_entry%"${_entry##*[![:space:]]}"}"
    if [[ -z "$_entry" ]]; then continue; fi
    _h="${_entry%%:*}"
    _p=""
    [[ "$_entry" == *:* ]] && _p="${_entry#*:}"
    _h=$(printf '%s' "$_h" | tr '[:upper:]' '[:lower:]')
    if ! valid_host "$_h" || { [[ -n "$_p" ]] && ! [[ "$_p" =~ ^[0-9]{1,5}$ ]]; }; then
      HOSTS_INVALID=$((HOSTS_INVALID + 1))
      continue
    fi
    add_host "$_h"
    if [[ -n "$_p" ]]; then EXPECT_LINES+=("MAIL_EXPECT|$_h|$_p"); fi
  done
  if (( HOSTS_INVALID > 0 )); then
    echo "Invalid --hosts entry (expected host[:port], comma-separated)" >&2
    exit 1
  fi
fi

init_report "mac-mail" "macOS Mail Connectivity Report" \
  "Log folder: $LOG_DIR_DISPLAY" \
  "Active probes: $([[ "$PROBE" -eq 1 ]] && echo on || echo off)"

# --- Mail connection logs ---
LOG_SECTION="$JOBS_DIR/mail-logs.txt"
LOG_FILES=()
LOG_STATE=ok
{
  echo "MAIL_LOG_DIR: $LOG_DIR_DISPLAY"
  # The first touch of another app's container can raise a macOS privacy
  # prompt; every access is bounded, so an unanswered prompt cannot hang
  # the run. The time caps before the probes add up to 48 s, the probes to
  # 30 s: under the MCP runner's 90 s.
  if ! run_with_timeout 4 test -d "$LOG_DIR" 2>/dev/null; then
    LOG_STATE=missing
  else
    listing="$JOBS_DIR/mail-log-files.txt"
    rc=0
    # Trailing slash: follow a symlinked log folder.
    run_with_timeout 6 find "$LOG_DIR/" -maxdepth 1 -type f \
      -name '*-????????-????-????-????-????????????.txt' \
      > "$listing" 2>/dev/null || rc=$?
    if (( rc != 0 )); then
      LOG_STATE=unreadable
    else
      while IFS= read -r f; do
        if [[ -n "$f" ]] && ((${#LOG_FILES[@]} < MAX_LOG_FILES)); then LOG_FILES+=("$f"); fi
      done < <(sort "$listing")
      if ((${#LOG_FILES[@]} == 0)); then LOG_STATE=empty; fi
    fi
  fi
  echo "MAIL_LOG_STATE: $LOG_STATE"
  echo "MAIL_LOG_FILES: ${#LOG_FILES[@]}"

  if [[ "$LOG_STATE" == "ok" ]]; then
    # Hosts: the caller's list, else the "<host>-<UUID>.txt" file names.
    if ((${#HOSTS[@]} == 0)); then
      for f in "${LOG_FILES[@]}"; do
        base="${f##*/}"
        base="${base%.txt}"
        h="${base%-????????-????-????-????-????????????}"
        # Only "<host>-<UUID>.txt" names a host: any other .txt in a
        # caller-chosen folder must not become a probe target.
        if [[ "$h" == "$base" ]]; then continue; fi
        h=$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]')
        if valid_host "$h"; then add_host "$h"; fi
      done
      filter=""
    else
      filter="${HOSTS[*]}"
    fi

    newest_mtime=0
    # BSD and GNU stat disagree on the flag (GNU reads -f as "file system").
    if [[ "$(uname -s)" == "Darwin" ]]; then stat_fmt=(-f %m); else stat_fmt=(-c %Y); fi
    while IFS= read -r m; do
      if [[ "$m" =~ ^[0-9]+$ ]] && (( m > newest_mtime )); then newest_mtime=$m; fi
    done < <(run_with_timeout 6 stat "${stat_fmt[@]}" "${LOG_FILES[@]}" 2>/dev/null || true)
    if (( newest_mtime > 0 )); then
      echo "MAIL_LOG_AGE_MIN: $(( ($(date +%s) - newest_mtime) / 60 ))"
    fi

    parsed="$JOBS_DIR/mail-log-parsed.txt"
    rc=0
    run_with_timeout 30 awk -v filter="$filter" "$MAIL_LOG_AWK" "${LOG_FILES[@]}" > "$parsed" 2>/dev/null || rc=$?
    if (( rc != 0 )); then
      echo "MAIL_LOG_PARSE: failed (exit $rc)"
    else
      sort "$parsed"
    fi
  fi

  if ((${#EXPECT_LINES[@]} > 0)); then
    printf '%s\n' "${EXPECT_LINES[@]}"
  fi
  if ((${#HOSTS[@]} > MAX_HOSTS)); then
    echo "MAIL_HOSTS_TRUNCATED: ${#HOSTS[@]}"
  fi
  if ((${#HOSTS[@]} > 0)); then
    echo "MAIL_HOSTS: ${HOSTS[*]}"
  else
    echo "MAIL_HOSTS: none"
  fi
  echo "MAIL_PROBES: $([[ "$PROBE" -eq 1 ]] && echo on || echo off)"
} > "$LOG_SECTION"
append_job_section "Mail connection logs (Connection Doctor)" \
  "parse $LOG_DIR_DISPLAY/*.txt (host, port, status, counts only: no log content is printed)" "$LOG_SECTION"

# --- Network filters ---
netfilter_markers > "$JOBS_DIR/netfilter.txt"
append_job_section "Network filters (Little Snitch, LuLu, VPN, proxy, system extensions)" \
  "systemextensionsctl list; scutil --nc list; scutil --proxy; sysctl -n kern.boottime" "$JOBS_DIR/netfilter.txt"

# --- Active probes ---
if [[ "$PROBE" -eq 1 ]] && ((${#HOSTS[@]} > 0)); then
  SELF="$SCRIPT_DIR/$(basename "$0")"
  run --timeout 15 "Control probe: TCP ${CONTROL_HOST}:${CONTROL_PORT}" /bin/bash "$SELF" --probe-control
  _n=0
  for _h in "${HOSTS[@]}"; do
    _n=$((_n + 1))
    if (( _n > MAX_HOSTS )); then break; fi
    run --timeout 30 "Active probes: $_h (TCP 993/143/587/465/443, TLS, DNS)" /bin/bash "$SELF" --probe-host "$_h"
  done
fi

collect_jobs
finish_report
