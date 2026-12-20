#!/usr/bin/env bash
# lib-network.sh — normalize raw network-probe output into stable markers.
# Keep transport exit status separate from parsed evidence: a timeout is not
# proof of 100% packet loss, and curl's HTTP 000 is not an HTTP response.

network_normalize_ping() {
  local rc="$1" target="$2" key loss result
  case "$target" in
    1111|8888) key="PING_${target}" ;;
    *) echo "Invalid ping target key: $target" >&2; return 2 ;;
  esac

  # Parse only a complete English ping summary. In particular, do not turn an
  # empty/denied/localized result or a timeout into fabricated packet loss.
  loss=$(awk '
    /^[0-9]+ packets transmitted, [0-9]+ (packets )?received, / {
      if (match($0, /[0-9]+([.][0-9]+)?% packet loss/)) {
        value = substr($0, RSTART, RLENGTH)
        sub(/% packet loss$/, "", value)
        if (found || value + 0 > 100) bad = 1
        loss = value
        found = 1
      }
    }
    END {
      if (found && !bad) print loss
    }
  ')
  if [[ -z "$loss" ]]; then
    loss=unknown
    result=unknown
  elif [[ "$loss" =~ ^0([.]0+)?$ ]]; then
    result=ok
  elif [[ "$loss" =~ ^100([.]0+)?$ ]]; then
    result=unreachable
  else
    result=loss
  fi

  echo "${key}_LOSS_PCT: $loss"
  echo "${key}_RESULT: $result"
  echo "${key}_EXIT: $rc"
}

network_normalize_https() {
  local rc="$1" code parse
  # curl -w starts its write-out with "HTTP NNN". Missing or ambiguous output
  # is a parse failure even when curl itself exited zero.
  code=$(awk '
    /^HTTP [0-9][0-9][0-9]( |$)/ {
      if (found) bad = 1
      code = substr($0, 6, 3)
      found = 1
    }
    END {
      if (found && !bad) print code
    }
  ')
  if [[ -n "$code" ]]; then parse=ok; else parse=invalid; fi

  if (( rc == 0 )) && [[ "$code" =~ ^[0-9]{3}$ && "$code" != "000" ]]; then
    echo "HTTPS_RESULT: completed"
    echo "HTTPS_HTTP_CODE: $code"
  else
    echo "HTTPS_RESULT: failed"
    echo "HTTPS_CURL_EXIT: $rc"
    [[ -n "$code" ]] && echo "HTTPS_HTTP_CODE: $code"
  fi
  echo "HTTPS_PARSE: $parse"
}

network_normalize_tcp() {
  local rc="$1"
  if (( rc == 0 )); then
    echo "TCP_443_RESULT: ok"
  else
    echo "TCP_443_RESULT: failed"
  fi
  echo "TCP_443_EXIT: $rc"
}

# What one `route -n get default` lookup said. Args: exit status, output
# (stdout and stderr together). Prints:
#   found    exit 0 and an "interface:" field
#   none     "not in table" — route's answer when there is no such route,
#            whatever it exits with — or exit 0 with no output
#   unknown  a failed lookup, or output with no interface field
network_route_state() {
  local rc="$1" raw="$2" iface
  if grep -q "not in table" <<< "$raw"; then
    echo none
  elif (( rc != 0 )); then
    echo unknown
  elif [[ -z "${raw//[[:space:]]/}" ]]; then
    echo none
  else
    iface=$(printf '%s\n' "$raw" | awk '/^[[:space:]]*interface:/ {print $2; exit}')
    if [[ "$iface" =~ ^[a-z][a-z0-9]*$ ]]; then echo found; else echo unknown; fi
  fi
}

# Look up the default route: IPv4 first, then IPv6 when IPv4 answers that it
# has none, so an IPv6-only network is not read as "no default route". Sets
#   ROUTE_STATE      found | none | unknown (see network_route_state)
#   ROUTE_FAMILY     inet | inet6: the lookup the state comes from
#   ROUTE_RC         that lookup's exit status
#   ROUTE_RAW        that lookup's output
#   ROUTE_INTERFACE  the interface when found, else empty
#   ROUTE_GATEWAY    the gateway when found and the route has one, else empty
#   ROUTE_V4_STATE   what the IPv4 lookup alone said (ARP is IPv4)
# IPv4 "none" stands only when the IPv6 lookup also answers "none". An
# interface-scoped IPv6 route (flag IFSCOPE; every utun carries one, online
# or not) is not the system default and counts as "none".
# shellcheck disable=SC2034  # ROUTE_* are read by the jobs that source this
network_default_route() {
  local rc6=0 raw6 state6
  ROUTE_FAMILY=inet
  ROUTE_RC=0
  ROUTE_RAW=$(route -n get default 2>&1) || ROUTE_RC=$?
  ROUTE_STATE=$(network_route_state "$ROUTE_RC" "$ROUTE_RAW")
  ROUTE_V4_STATE=$ROUTE_STATE
  if [[ "$ROUTE_STATE" == none ]]; then
    raw6=$(route -n get -inet6 default 2>&1) || rc6=$?
    state6=$(network_route_state "$rc6" "$raw6")
    if [[ "$state6" == found ]] && grep -qE "flags:.*IFSCOPE" <<< "$raw6"; then
      state6=none
    fi
    if [[ "$state6" != none ]]; then
      ROUTE_FAMILY=inet6
      ROUTE_RC=$rc6
      ROUTE_RAW=$raw6
      ROUTE_STATE=$state6
    fi
  fi
  ROUTE_INTERFACE=""
  ROUTE_GATEWAY=""
  if [[ "$ROUTE_STATE" == found ]]; then
    ROUTE_INTERFACE=$(printf '%s\n' "$ROUTE_RAW" | awk '/^[[:space:]]*interface:/ {print $2; exit}')
    ROUTE_GATEWAY=$(printf '%s\n' "$ROUTE_RAW" | awk '/^[[:space:]]*gateway:/ {print $2; exit}')
  fi
}

network_normalize_interface() {
  local route_rc="$1" ifconfig_rc="$2" route_raw="$3" ifconfig_raw="$4"
  local iface

  # route reports a missing default route on stderr ("route: writing to
  # routing socket: not in table"); callers pass 2>&1. That is an answer,
  # whatever the exit status.
  if grep -q "not in table" <<< "$route_raw"; then
    echo "NET_INTERFACE: none"
    echo "NET_LINK: unknown"
    echo "NET_IP: unknown"
    return 0
  fi
  if (( route_rc != 0 )); then
    echo "NET_INTERFACE: unknown"
    echo "NET_LINK: unknown"
    echo "NET_IP: unknown"
    return 0
  fi
  if [[ -z "${route_raw//[[:space:]]/}" ]]; then
    # A successful route lookup with no route data is evidence of no default
    # route; non-empty but unparseable data is not.
    echo "NET_INTERFACE: none"
    echo "NET_LINK: unknown"
    echo "NET_IP: unknown"
    return 0
  fi

  iface=$(printf '%s\n' "$route_raw" | awk '/^[[:space:]]*interface:/ {print $2; exit}')
  if [[ ! "$iface" =~ ^[a-z][a-z0-9]*$ ]]; then
    echo "NET_INTERFACE: unknown"
    echo "NET_LINK: unknown"
    echo "NET_IP: unknown"
    return 0
  fi
  echo "NET_INTERFACE: $iface"

  if (( ifconfig_rc != 0 )) || [[ -z "${ifconfig_raw//[[:space:]]/}" ]] || \
    ! grep -qE "^${iface}: flags=" <<< "$ifconfig_raw"; then
    echo "NET_LINK: unknown"
    echo "NET_IP: unknown"
    return 0
  fi

  if grep -q "status: active" <<< "$ifconfig_raw" || \
    grep -qE "^${iface}: flags=.*<[^>]*UP" <<< "$ifconfig_raw"; then
    echo "NET_LINK: active"
  elif grep -q "status: inactive" <<< "$ifconfig_raw"; then
    echo "NET_LINK: inactive"
  else
    echo "NET_LINK: unknown"
  fi
  if grep -qE "^[[:space:]]*inet(6)?[[:space:]]" <<< "$ifconfig_raw"; then
    echo "NET_IP: yes"
  else
    echo "NET_IP: no"
  fi
}

# Little Snitch extension state from `systemextensionsctl list` (stdin).
# A list that failed or came back empty says nothing about the extensions:
# both markers are "unknown", never "absent" (which reads as "not filtering").
# Usage: systemextensionsctl list | network_normalize_ls_extensions <exit status>
network_normalize_ls_extensions() {
  local rc="$1" raw kind key state
  raw=$(cat)
  for kind in networkextension endpointsecurity; do
    case "$kind" in
      networkextension) key=LS_EXT_NETWORK ;;
      *) key=LS_EXT_ENDPOINTSEC ;;
    esac
    if (( rc != 0 )) || [[ -z "${raw//[[:space:]]/}" ]]; then
      state=unknown
    elif grep -q "at.obdev.littlesnitch.${kind}.*activated enabled" <<< "$raw"; then
      state=activated
    elif grep -q "at.obdev.littlesnitch.${kind}" <<< "$raw"; then
      state=installed-not-activated
    else
      state=absent
    fi
    echo "${key}: ${state}"
  done
}
