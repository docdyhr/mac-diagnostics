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
#   ITEM_STATUS|<plist name>|<program>|<status>
# status: SIGNED | UNSIGNED | UNREADABLE | MISSING | TEMP-PATH | SCRIPT | NO-PROGRAM
# (and ITEM_STATUS|(truncated)||CAPPED-AT-40 when the cap is hit).

assess_persistence_items() {
  shopt -s nullglob
  local seen="" count=0 plist name prog
  for plist in ~/Library/LaunchAgents/*.plist \
               /Library/LaunchAgents/*.plist \
               /Library/LaunchDaemons/*.plist; do
    name=$(basename "$plist")
    case "$name" in com.apple.*) continue ;; esac
    prog=$(/usr/libexec/PlistBuddy -c "Print :Program" "$plist" 2>/dev/null \
      || /usr/libexec/PlistBuddy -c "Print :ProgramArguments:0" "$plist" 2>/dev/null \
      || echo "")
    if [[ -z "$prog" ]]; then
      echo "ITEM_STATUS|$name||NO-PROGRAM"
      continue
    fi
    case " $seen " in *" $prog "*) continue ;; esac
    seen="$seen $prog"
    count=$((count + 1))
    if (( count > 40 )); then
      echo "ITEM_STATUS|(truncated)||CAPPED-AT-40"
      break
    fi
    if [[ ! -e "$prog" ]]; then
      echo "ITEM_STATUS|$name|$prog|MISSING"
      continue
    fi
    case "$prog" in
      /tmp/*|/private/tmp/*|/var/folders/*|/private/var/folders/*)
        echo "ITEM_STATUS|$name|$prog|TEMP-PATH"
        continue
        ;;
    esac
    # Root-only binaries (e.g. /Library/PrivilegedHelperTools, mode
    # -rwx--x--x) make codesign fail with permission denied, not because
    # they are unsigned — report them separately so they do not WARN.
    if [[ ! -r "$prog" ]]; then
      echo "ITEM_STATUS|$name|$prog|UNREADABLE"
      continue
    fi
    # Scripts cannot be code-signed; being unsigned is expected for them.
    case "$prog" in
      *.sh|*.py|*.pl|*.rb|*.command)
        echo "ITEM_STATUS|$name|$prog|SCRIPT"
        continue
        ;;
    esac
    if head -c 2 "$prog" 2>/dev/null | grep -q '^#!'; then
      echo "ITEM_STATUS|$name|$prog|SCRIPT"
      continue
    fi
    if codesign -v "$prog" 2>/dev/null; then
      echo "ITEM_STATUS|$name|$prog|SIGNED"
    else
      echo "ITEM_STATUS|$name|$prog|UNSIGNED"
    fi
  done
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
  assess_persistence_items
fi
