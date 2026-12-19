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

network_normalize_interface() {
  local route_rc="$1" ifconfig_rc="$2" route_raw="$3" ifconfig_raw="$4"
  local iface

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
