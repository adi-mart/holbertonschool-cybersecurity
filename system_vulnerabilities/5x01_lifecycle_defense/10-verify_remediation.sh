#!/bin/bash
set -uo pipefail

printf '=== Remediation Verification ===\n\n'
printf 'Checking remediation targets from the exercise assessment...\n\n'
passed=0
total=8

report() {
    local severity=$1
    local title=$2
    local result=$3
    printf '[%s] %s\n  Status: %s\n\n' "$severity" "$title" "$result"
    [[ "$result" == REMEDIATED* ]] && passed=$((passed + 1))
}

vsftpd_ok=1
dpkg-query -W -f='${db:Status-Status}' vsftpd 2>/dev/null | grep -qx installed && vsftpd_ok=0
if ! command -v ss >/dev/null 2>&1; then
    vsftpd_ok=0
elif ss -ltnH 2>/dev/null | awk '$4 ~ /:21$/ { found=1 } END { exit !found }'; then
    vsftpd_ok=0
fi
if (( vsftpd_ok )); then
    report CRITICAL 'CVE-2011-2523 vsftpd backdoor' 'REMEDIATED (package absent and port 21 not listening)'
else
    report CRITICAL 'CVE-2011-2523 vsftpd backdoor' 'NOT REMEDIATED (service/package remains or port 21 is listening)'
fi

apache_ok=0
apache_version=$(dpkg-query -W -f='${Version}' apache2-bin 2>/dev/null || true)
if [[ -n "$apache_version" ]]; then
    changelog=$(dpkg-query -L apache2-bin 2>/dev/null | grep -E '/changelog(\.Debian)?(\.gz|\.xz)?$' | head -n 1 || true)
    if [[ -n "$changelog" ]]; then
        case "$changelog" in
            *.gz) changelog_search=(zgrep -E) ;;
            *.xz) changelog_search=(xzgrep -E) ;;
            *) changelog_search=(grep -E) ;;
        esac
        if "${changelog_search[@]}" 'CVE-2021-(44790|39275)' "$changelog" >/dev/null 2>&1; then
            apache_ok=1
        fi
    fi
fi
if (( apache_ok )); then
    report HIGH 'Apache security fixes (CVE-2021-*)' "REMEDIATED (vendor changelog records applicable fixes; package $apache_version)"
else
    report HIGH 'Apache security fixes (CVE-2021-*)' "UNCONFIRMED (installed package: ${apache_version:-not installed}; verify vendor advisory/backports)"
fi

ssh_effective=$(sshd -T 2>/dev/null || true)
if grep -qi '^PermitRootLogin no$' <<<"$ssh_effective" &&
    grep -qi '^PasswordAuthentication no$' <<<"$ssh_effective"; then
    report HIGH 'SSH root/password authentication' 'REMEDIATED (effective configuration disables both)'
else
    report HIGH 'SSH root/password authentication' 'NOT REMEDIATED (effective sshd settings are not hardened)'
fi

mysql_ok=0
if [[ -r /root/.mysql_secret ]] &&
    mysql --defaults-extra-file=/root/.mysql_secret -NBe 'SELECT 1' >/dev/null 2>&1; then
    mysql_ok=1
fi
if (( mysql_ok )); then
    report HIGH 'MySQL root password' 'REMEDIATED (local authentication succeeds with protected credentials)'
else
    report HIGH 'MySQL root password' 'NOT VERIFIED (protected credentials missing or login failed)'
fi

if [[ -r /etc/mysql/mysql.conf.d/mysqld.cnf ]] &&
    mysql --defaults-extra-file=/root/.mysql_secret -NBe 'SELECT @@global.bind_address' 2>/dev/null |
    grep -qx '127.0.0.1'; then
    report HIGH 'MySQL network exposure' 'REMEDIATED (server reports localhost-only binding)'
else
    report HIGH 'MySQL network exposure' 'NOT REMEDIATED (localhost-only binding not verified)'
fi

backup_mode=$(stat -c '%a' /usr/local/bin/backup 2>/dev/null || true)
if [[ ! -e /usr/local/bin/backup ]] ||
    { [[ -n "$backup_mode" ]] && (( (8#$backup_mode & 06000) == 0 )); }; then
    report MEDIUM 'SUID/SGID binary /usr/local/bin/backup' 'REMEDIATED (privilege bits absent or file not present)'
else
    report MEDIUM 'SUID/SGID binary /usr/local/bin/backup' 'NOT REMEDIATED (privilege bits or mode remain)'
fi

cron_mode=$(stat -c '%a' /etc/cron.daily/backup.sh 2>/dev/null || true)
if [[ ! -e /etc/cron.daily/backup.sh ]] || (( (8#$cron_mode & 0002) == 0 )); then
    report MEDIUM 'World-writable cron script' 'REMEDIATED (not world-writable or file not present)'
else
    report MEDIUM 'World-writable cron script' "NOT REMEDIATED (mode $cron_mode)"
fi

env_ok=0
if [[ -L /var/www/html/.env && -f /etc/novatech/app.env ]] &&
    grep -Rq 'Require all denied' /etc/apache2/conf-enabled/deny-web-env.conf 2>/dev/null; then
    env_ok=1
elif [[ ! -e /var/www/html/.env ]]; then
    env_ok=1
fi
if (( env_ok )); then
    report MEDIUM 'Exposed credentials in webroot' 'REMEDIATED (externalized or absent; web access denied when linked)'
else
    report MEDIUM 'Exposed credentials in webroot' 'NOT REMEDIATED (webroot credential file/symlink remains exposed)'
fi

printf 'Summary: %s/%s remediation checks passed\n' "$passed" "$total"
if (( passed == total )); then
    printf 'Remediation checks passed. Confirm unverified report candidates against vendor advisories before declaring the host fully remediated.\n'
    exit 0
fi
printf 'Outstanding or unconfirmed checks remain; system is not ready to declare fully remediated.\n'
exit 1
