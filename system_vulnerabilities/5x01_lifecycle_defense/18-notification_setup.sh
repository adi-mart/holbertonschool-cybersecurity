#!/bin/bash
set -euo pipefail

printf '=== Notification Configuration ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi

config=/etc/apt/apt.conf.d/50unattended-upgrades
[[ -f "$config" ]] || {
    printf 'Error: %s does not exist; install unattended-upgrades first.\n' "$config" >&2
    exit 1
}
backup="${config}.backup.$(date +%Y%m%d%H%M%S)"
cp -p -- "$config" "$backup"
temp_file=$(mktemp)
awk '
    BEGIN {
        key[1]="Mail"
        value[1]="root"
        key[2]="MailOnlyOnError"
        value[2]="false"
        key[3]="MailReport"
        value[3]="on-change"
        key[4]="SyslogEnable"
        value[4]="true"
        key[5]="SyslogFacility"
        value[5]="daemon"
        key[6]="LogDir"
        value[6]="/var/log/unattended-upgrades"
    }
    {
        for (i=1; i<=6; i++) {
            directive="Unattended-Upgrade::" key[i]
            if ($1 == directive) {
                if (!seen[i]++) print directive " \"" value[i] "\";"
                next
            }
        }
        print
    }
    END {
        for (i=1; i<=6; i++) {
            if (!seen[i]) print "Unattended-Upgrade::" key[i] " \"" value[i] "\";"
        }
    }
' "$config" >"$temp_file"
install -o root -g root -m 0644 "$temp_file" "$config"
rm -f -- "$temp_file"
install -d -o root -g root -m 0750 /var/log/unattended-upgrades

if ! effective=$(apt-config dump); then
    cp -p -- "$backup" "$config"
    printf 'Error: apt-config could not parse the updated configuration; original restored.\n' >&2
    exit 1
fi
for setting in \
    'Unattended-Upgrade::Mail "root";' \
    'Unattended-Upgrade::MailOnlyOnError "false";' \
    'Unattended-Upgrade::MailReport "on-change";' \
    'Unattended-Upgrade::SyslogEnable "true";' \
    'Unattended-Upgrade::SyslogFacility "daemon";' \
    'Unattended-Upgrade::LogDir "/var/log/unattended-upgrades";'; do
    if ! grep -Fqx "$setting" <<<"$effective"; then
        cp -p -- "$backup" "$config"
        printf 'Error: APT did not load "%s"; original configuration restored.\n' "$setting" >&2
        exit 1
    fi
done

printf 'Email settings:\n'
printf '  Mail: "root" (local delivery)\n'
printf '  MailOnlyOnError: "false"\n'
printf '  MailReport: "on-change"\n\n'
printf 'Logging settings:\n'
printf '  SyslogEnable: "true"\n'
printf '  SyslogFacility: "daemon"\n\n'
printf 'Log locations:\n'
printf '  /var/log/unattended-upgrades/unattended-upgrades.log\n'
printf '  /var/log/unattended-upgrades/unattended-upgrades-dpkg.log\n\n'
if [[ ! -x /usr/sbin/sendmail && ! -x /usr/bin/mail ]]; then
    printf 'Warning: no local mail transport was detected; configure one to deliver reports.\n' >&2
fi
printf 'Notification system configured.\n'
printf 'Update activity will be logged; email delivery requires a working local mail transport.\n'
