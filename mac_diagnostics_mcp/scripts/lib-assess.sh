#!/usr/bin/env bash
# lib-assess.sh — code-signing spot-check for third-party persistence items.
#
# Shared by mac-security.sh (always on) and mac-startup-items.sh (--assess).
# Can be sourced (defines assess_persistence_items) or executed directly so
# it works under `timeout` in a script's run() helper:
#
#   run "Persistence items: code-signing spot-check" bash "$LIB_DIR/lib-assess.sh"
#
# Prints one normalized line per item:
#   ITEM_STATUS|<scope>:<plist name>|<target>|<status>
# status:
#   SIGNED | ADHOC-BREW | ADHOC | UNSIGNED | UNREADABLE | MISSING | TEMP-PATH | SCRIPT | NO-PROGRAM
# (and ITEM_STATUS|(truncated)||CAPPED-AT-100 when the cap is hit).
#
# Key guarantees:
# - Never skips a plist just because an earlier plist used the same binary or
#   interpreter (e.g. two `/bin/bash` LaunchAgents are both inspected).
# - Unwraps common shell/language interpreters (`/bin/bash`, `/usr/bin/env`,
#   `python3`, `node`, `ruby`, ...) to inspect the actual target script/path or
#   `-c` inline command for `/tmp` paths.
# - Distinguishes Apple/Developer-ID signatures (`SIGNED`) from linker ad-hoc
#   signatures (`ADHOC-BREW` under Homebrew prefixes, `ADHOC` elsewhere);
#   a valid signature that does not chain to Apple (self-signed) is `ADHOC`.

export LC_ALL=C
export LANG=C

_is_temp_path() {
  case "$1" in
    /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*) return 0 ;;
    *) return 1 ;;
  esac
}

_contains_temp_path() {
  case "$1" in
    */tmp/*|*/var/folders/*) return 0 ;;
    *) return 1 ;;
  esac
}

_is_interpreter_name() {
  case "$1" in
    sh|bash|zsh|dash|ksh|fish|env|python|python[0-9]*|node|bun|deno|ruby|perl|osascript)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

_expand_home() {
  # Intentional literal tilde match on unexpanded plist strings.
  # shellcheck disable=SC2088
  if [[ "$1" == "~/"* ]]; then
    echo "$HOME/${1:2}"
  else
    echo "$1"
  fi
}

_classify_path() {
  local target="$1"
  local cache_file="$2"

  if _is_temp_path "$target"; then
    echo "TEMP-PATH"
    return
  fi
  if [[ ! -e "$target" ]]; then
    echo "MISSING"
    return
  fi
  # Root-only binaries (e.g. /Library/PrivilegedHelperTools, mode -rwx--x--x)
  # make codesign fail with permission denied, not because they are unsigned.
  if [[ ! -r "$target" ]]; then
    echo "UNREADABLE"
    return
  fi
  case "$target" in
    *.sh|*.py|*.pl|*.rb|*.js|*.ts|*.mjs|*.command|*.scpt|*.applescript)
      echo "SCRIPT"
      return
      ;;
  esac
  if head -c 2 "$target" 2>/dev/null | grep -q '^#!'; then
    echo "SCRIPT"
    return
  fi

  if [[ -f "$cache_file" ]]; then
    local cached
    # Exact match on the path field: a substring match would hand
    # /bin/tool the verdict cached for /Users/x/bin/tool.
    cached=$(awk -F'|' -v t="$target" '$1 == t {print $2; exit}' "$cache_file" 2>/dev/null || true)
    if [[ -n "$cached" ]]; then
      echo "$cached"
      return
    fi
  fi

  local result="UNSIGNED"
  if codesign -v "$target" 2>/dev/null; then
    local dv
    dv=$(codesign -dv "$target" 2>&1 || true)
    if echo "$dv" | grep -q '^Signature=adhoc'; then
      case "$target" in
        /opt/homebrew/*|/usr/local/Cellar/*|/usr/local/opt/*)
          result="ADHOC-BREW"
          ;;
        *)
          result="ADHOC"
          ;;
      esac
    elif codesign -v -R='anchor apple or anchor apple generic' "$target" 2>/dev/null; then
      # Chains to Apple's root: Apple, App Store, or Developer ID.
      result="SIGNED"
    else
      # Valid signature from a certificate that does not chain to Apple
      # (self-signed / private CA) — no better than ad-hoc for trust.
      result="ADHOC"
    fi
  fi

  echo "${target}|${result}" >> "$cache_file"
  echo "$result"
}

_assess_single_plist() {
  local scope="$1"
  local plist="$2"
  local cache_file="$3"
  local name label prog arg0 base

  name=$(basename "$plist")
  label="${scope}:${name}"

  prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$plist" 2>/dev/null || true)
  arg0=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$plist" 2>/dev/null || true)
  [[ -z "$prog" ]] && prog="$arg0"

  if [[ -z "$prog" ]]; then
    echo "ITEM_STATUS|${label}||NO-PROGRAM"
    return 0
  fi

  prog=$(_expand_home "$prog")
  base=$(basename "$prog")

  # Unwrap shell/script interpreters to inspect the actual payload argument.
  if _is_interpreter_name "$base"; then
    # Verify the interpreter itself exists/isn't in a temp path first.
    if _is_temp_path "$prog"; then
      echo "ITEM_STATUS|${label}|${prog}|TEMP-PATH"
      return 0
    fi
    if [[ "$prog" == /* && ! -e "$prog" ]]; then
      echo "ITEM_STATUS|${label}|${prog}|MISSING"
      return 0
    fi

    local idx=1 arg next_arg wd candidate
    while (( idx <= 8 )); do
      arg=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:${idx}" "$plist" 2>/dev/null || true)
      [[ -z "$arg" ]] && break

      if [[ "$arg" == "-c" || "$arg" == "-e" ]]; then
        next_arg=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$((idx + 1))" "$plist" 2>/dev/null || true)
        if _contains_temp_path "$next_arg"; then
          echo "ITEM_STATUS|${label}|${prog} ${arg} (temp-path inline)|TEMP-PATH"
        else
          echo "ITEM_STATUS|${label}|${prog} ${arg} (inline script)|SCRIPT"
        fi
        return 0
      fi

      if [[ "$arg" == "-m" ]]; then
        next_arg=$(/usr/libexec/PlistBuddy -c "Print :ProgramArguments:$((idx + 1))" "$plist" 2>/dev/null || true)
        echo "ITEM_STATUS|${label}|${prog} -m ${next_arg:-?}|SCRIPT"
        return 0
      fi

      # Skip flags, env KEY=VALUE assignments, and chained interpreter names
      # (e.g. `/usr/bin/env bash /path/to/script.sh`).
      case "$arg" in
        -*|*=*) idx=$((idx + 1)); continue ;;
      esac
      if _is_interpreter_name "$(basename "$arg")"; then
        idx=$((idx + 1))
        continue
      fi

      candidate=$(_expand_home "$arg")
      if [[ "$candidate" != /* ]]; then
        wd=$(/usr/libexec/PlistBuddy -c "Print :WorkingDirectory" "$plist" 2>/dev/null || true)
        wd=$(_expand_home "$wd")
        if [[ -n "$wd" ]]; then
          candidate="${wd%/}/${candidate}"
        else
          echo "ITEM_STATUS|${label}|${prog} ${arg}|SCRIPT"
          return 0
        fi
      fi

      local sub_status
      sub_status=$(_classify_path "$candidate" "$cache_file")
      echo "ITEM_STATUS|${label}|${candidate}|${sub_status}"
      return 0
    done

    # Interpreter with no inspectable script file (e.g. interactive/flag-only).
    echo "ITEM_STATUS|${label}|${prog}|SCRIPT"
    return 0
  fi

  local status
  status=$(_classify_path "$prog" "$cache_file")
  echo "ITEM_STATUS|${label}|${prog}|${status}"
}

assess_persistence_items() {
  shopt -s nullglob
  local cache_file
  cache_file=$(mktemp "${TMPDIR:-/tmp}/mac-assess-cache.XXXXXX")
  _ASSESS_CACHE_FILE="$cache_file"
  # Allow overriding directories in unit tests via MAC_DIAG_LAUNCH_DIRS
  # ("user:/path1;agent:/path2;daemon:/path3").
  # Note: /System/Library/Launch* is intentionally not scanned; any com.apple.*
  # plist placed in user/admin launch directories IS inspected rather than
  # skipped so masquerading plists cannot bypass verification (legitimate
  # Apple-signed binaries still classify as SIGNED).
  local spec="${MAC_DIAG_LAUNCH_DIRS:-user:$HOME/Library/LaunchAgents;agent:/Library/LaunchAgents;daemon:/Library/LaunchDaemons}"

  local count=0 entry scope dir plist
  local entries=()
  IFS=';' read -r -a entries <<< "$spec"

  for entry in "${entries[@]}"; do
    scope="${entry%%:*}"
    dir="${entry#*:}"
    [[ -d "$dir" ]] || continue
    for plist in "$dir"/*.plist; do
      count=$((count + 1))
      if (( count > 100 )); then
        echo "ITEM_STATUS|(truncated)||CAPPED-AT-100"
        rm -f "$cache_file"
        return 0
      fi
      _assess_single_plist "$scope" "$plist" "$cache_file"
    done
  done

  rm -f "$cache_file"
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  _ASSESS_CACHE_FILE=""
  trap 'rm -f "${_ASSESS_CACHE_FILE:-}"' EXIT
  assess_persistence_items
fi
