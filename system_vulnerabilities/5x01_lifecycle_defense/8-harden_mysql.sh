#!/bin/bash
set -euo pipefail

printf '=== MySQL Hardening ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
config=/etc/mysql/mysql.conf.d/mysqld.cnf
[[ -f "$config" ]] || {
    printf 'Error: %s does not exist.\n' "$config" >&2
    exit 1
}
command -v mysql >/dev/null 2>&1 || {
    printf 'Error: mysql client is unavailable.\n' >&2
    exit 127
}
command -v openssl >/dev/null 2>&1 || {
    printf 'Error: openssl is required to generate a root password.\n' >&2
    exit 127
}

backup="${config}.backup.$(date +%Y%m%d%H%M%S)"
cp -p -- "$config" "$backup"
printf 'Backup created: %s\n\n' "$backup"
password=$(openssl rand -hex 24)
secret_tmp=$(mktemp /root/.mysql_secret.XXXXXX)
chmod 0600 "$secret_tmp"
printf '[client]\nuser=root\npassword=%s\nprotocol=socket\n' "$password" >"$secret_tmp"

printf 'Securing MySQL...\n'
printf '  Root password: Setting (stored in /root/.mysql_secret)\n'
printf '  Anonymous users: Removing\n'
printf '  Remote root login: Disabling\n'
printf '  Test database: Removing\n'
printf '  Bind address: setting to 127.0.0.1\n'

if [[ -f /root/.my.cnf ]]; then
    mysql_admin=(mysql --defaults-extra-file=/root/.my.cnf --protocol=socket)
else
    mysql_admin=(mysql --protocol=socket -uroot)
fi
if ! "${mysql_admin[@]}" <<SQL
ALTER USER 'root'@'localhost' IDENTIFIED BY '$password';
DELETE FROM mysql.user WHERE User = '';
DELETE FROM mysql.user WHERE User = 'root' AND Host NOT IN ('localhost');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db = 'test' OR Db LIKE 'test\\_%';
FLUSH PRIVILEGES;
SQL
then
    rm -f -- "$secret_tmp"
    printf 'Error: could not secure MySQL accounts; configuration was not changed.\n' >&2
    exit 1
fi
mv -- "$secret_tmp" /root/.mysql_secret
chmod 0600 /root/.mysql_secret

config_tmp=$(mktemp)
awk '
    BEGIN { in_mysqld = 0; saw_mysqld = 0; set_bind = 0 }
    /^[[:space:]]*\[/ {
        if (in_mysqld && !set_bind) {
            print "bind-address = 127.0.0.1"
            set_bind = 1
        }
        in_mysqld = (tolower($0) ~ /^[[:space:]]*\[mysqld\][[:space:]]*$/)
        if (in_mysqld) saw_mysqld = 1
        print
        next
    }
    in_mysqld && tolower($1) == "bind-address" {
        if (!set_bind) print "bind-address = 127.0.0.1"
        set_bind = 1
        next
    }
    { print }
    END {
        if (in_mysqld && !set_bind) print "bind-address = 127.0.0.1"
        if (!saw_mysqld) exit 2
    }
' "$config" >"$config_tmp" || {
    rm -f -- "$config_tmp"
    printf 'Error: no [mysqld] section found; database password was changed but bind setting was not.\n' >&2
    exit 1
}
install -o root -g root -m 0644 "$config_tmp" "$config"
rm -f -- "$config_tmp"

printf '\nRestarting MySQL...\n'
if command -v systemctl >/dev/null 2>&1; then
    systemctl restart mysql
    printf '  mysql.service: Restarted\n'
else
    service mysql restart
    printf '  mysql: Restarted\n'
fi

if ! mysql --defaults-extra-file=/root/.mysql_secret -NBe \
    "SELECT @@global.bind_address" | grep -qx '127.0.0.1'; then
    printf 'Error: MySQL is not reporting a localhost-only bind address.\n' >&2
    exit 1
fi
printf '\nVerification:\n'
printf '  Local root access: OK (using protected credentials)\n'
printf '  Remote connections: REFUSED (bind localhost only)\n\n'
printf 'MySQL hardened successfully.\n'
