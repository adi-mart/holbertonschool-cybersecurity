#!/bin/bash
set -euo pipefail

printf '=== Permission Remediation ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi

printf 'SUID/SGID issues:\n'
if [[ -f /usr/local/bin/backup ]]; then
    chmod u-s,g-s /usr/local/bin/backup
    printf '  /usr/local/bin/backup: SUID/SGID bits removed\n'
else
    printf '  /usr/local/bin/backup: Not present\n'
fi

printf '\nWorld-writable files:\n'
for file in /etc/cron.daily/backup.sh /opt/scripts/cleanup.sh; do
    if [[ -f "$file" ]]; then
        chmod 0755 "$file"
        printf '  %s: mode set to 0755\n' "$file"
    else
        printf '  %s: Not present\n' "$file"
    fi
done

printf '\nSensitive file permissions:\n'
if [[ -f /var/www/html/config.php ]]; then
    chown www-data:www-data /var/www/html/config.php
    chmod 0640 /var/www/html/config.php
    printf '  /var/www/html/config.php: owner www-data, mode 0640\n'
else
    printf '  /var/www/html/config.php: Not present\n'
fi
if [[ -f /home/devops/.ssh/id_rsa ]]; then
    chmod 0600 /home/devops/.ssh/id_rsa
    printf '  /home/devops/.ssh/id_rsa: mode set to 0600\n'
else
    printf '  /home/devops/.ssh/id_rsa: Not present\n'
fi

printf '\nCredential exposure:\n'
web_env=/var/www/html/.env
external_env=/etc/novatech/app.env
apache_deny=/etc/apache2/conf-available/deny-web-env.conf
if [[ -e "$web_env" || -L "$web_env" ]]; then
    if [[ ! -d /etc/apache2/conf-available ]] || ! command -v a2enconf >/dev/null 2>&1; then
        printf 'Error: cannot ensure the .env symlink is denied by Apache; configure an equivalent web-server rule first.\n' >&2
        exit 1
    fi
    if [[ -f "$apache_deny" ]]; then
        cp -p -- "$apache_deny" "${apache_deny}.backup.$(date +%Y%m%d%H%M%S)"
    fi
    cat >"$apache_deny" <<'APACHE'
<FilesMatch "^\.env$">
    Require all denied
</FilesMatch>
APACHE
    a2enconf deny-web-env >/dev/null
    apache2ctl configtest
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet apache2; then
        systemctl reload apache2
    fi
fi
if [[ -e "$web_env" && ! -L "$web_env" ]]; then
    if [[ ! -d /etc/novatech ]]; then
        install -d -o root -g www-data -m 0750 /etc/novatech
    fi
    if [[ -e "$external_env" ]]; then
        printf 'Error: refusing to overwrite existing %s.\n' "$external_env" >&2
        exit 1
    fi
    mv -- "$web_env" "$external_env"
    chown root:www-data "$external_env"
    chmod 0640 "$external_env"
    ln -s "$external_env" "$web_env"
    printf '  %s: moved to %s; compatibility symlink created\n' "$web_env" "$external_env"
elif [[ -L "$web_env" ]]; then
    printf '  %s: already a symlink\n' "$web_env"
else
    printf '  %s: Not present\n' "$web_env"
fi

printf '\nAll permission issues remediated where the target files were present.\n'
