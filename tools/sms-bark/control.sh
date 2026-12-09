#!/bin/sh
# Shared lifecycle entry point for the authenticated dashboard and the Mac launcher.
set -eu
umask 077
base=/data/u60pro/sms-bark
init=/etc/init.d/u60-sms-bark
exec 9>"$base/service.lock"
/usr/bin/flock -n 9 || exit 1
test ! -L "$init"
if [ -e "$init" ]; then cmp -s "$base/service.init" "$init"; fi
case "${1:-}" in
  enable)
    "$base/worker" enable
    install_and_start() {
      if [ ! -e "$init" ]; then
        t=$(mktemp /etc/init.d/.u60-sms-bark.XXXXXX) || return 1
        if ! cp "$base/service.init" "$t" || ! chmod 755 "$t" || ! mv "$t" "$init"; then rm -f "$t"; return 1; fi
      fi
      "$init" enable && "$init" start
    }
    if ! install_and_start; then
      if [ -x "$init" ]; then "$init" stop || :; "$init" disable || :; fi
      "$base/worker" disable
      exit 1
    fi
    ;;
  disable)
    if [ -e "$init" ]; then "$init" disable && "$init" stop; fi
    "$base/worker" disable
    ;;
  *) exit 2 ;;
esac
