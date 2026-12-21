#!/usr/bin/env bash
# Pentmax MySQL bootstrap: creates the Pentmax schema and its two
# database accounts with least privilege.
#
#   <app user>      SELECT, INSERT, UPDATE, DELETE on the schema (no DDL)
#   <migrate user>  DML + DDL on the schema (CREATE, ALTER, DROP, INDEX, ...),
#                   no GRANT OPTION, no global privileges
#
# How it runs:
#   * Docker: mount this file into /docker-entrypoint-initdb.d/ of the
#     official mysql:8.4 image together with the two password files (Docker
#     secrets). The image runs it once, when the data directory is empty.
#   * Re-run (idempotent; resets both passwords and privileges), e.g. after
#     rotating a password or when release notes ask for it:
#       docker compose exec mysql bash /docker-entrypoint-initdb.d/10-pentmax-users.sh
#
# Environment (defaults match deploy/config/pentmax.example.yaml):
#   PENTMAX_DATABASE_NAME                   pentmax
#   PENTMAX_DATABASE_APP_USER               pentmax_app
#   PENTMAX_DATABASE_MIGRATE_USER           pentmax_migrate
#   PENTMAX_DATABASE_APP_PASSWORD_FILE      /run/secrets/db_app_password
#   PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE  /run/secrets/db_migrate_password
#   PENTMAX_DATABASE_ACCOUNT_HOST           %   (host part of both accounts;
#                                                restrict it if you can)
#
# Passwords are read from files only and never appear on a command line.
# This file may be sourced by the image's entrypoint, so it defines prefixed
# functions only and changes no shell options outside its subshells.

pentmax_bootstrap_fail() {
	echo "pentmax bootstrap: $*" >&2
	return 1
}

# pentmax_bootstrap_secret FILE: prints the secret, escaped for a SQL string
# literal. One trailing line ending is ignored, as in the Go configuration
# loader.
pentmax_bootstrap_secret() (
	set -euo pipefail
	local file=$1 value
	[[ -r $file ]] || pentmax_bootstrap_fail "cannot read secret file $file"
	value=$(<"$file")
	value=${value%$'\r'}
	[[ ${#value} -ge 16 ]] || pentmax_bootstrap_fail "secret in $file is shorter than 16 characters"
	[[ $value != *[[:cntrl:]]* ]] || pentmax_bootstrap_fail "secret in $file contains control characters"
	value=${value//\\/\\\\}
	value=${value//\'/\'\'}
	printf '%s' "$value"
)

# pentmax_bootstrap_sql: prints the bootstrap SQL to stdout.
pentmax_bootstrap_sql() (
	set -euo pipefail
	local db=${PENTMAX_DATABASE_NAME:-pentmax}
	local app=${PENTMAX_DATABASE_APP_USER:-pentmax_app}
	local mig=${PENTMAX_DATABASE_MIGRATE_USER:-pentmax_migrate}
	local host=${PENTMAX_DATABASE_ACCOUNT_HOST:-%}
	local app_file=${PENTMAX_DATABASE_APP_PASSWORD_FILE:-/run/secrets/db_app_password}
	local mig_file=${PENTMAX_DATABASE_MIGRATE_PASSWORD_FILE:-/run/secrets/db_migrate_password}

	# Same rules as the Go configuration validation; they also make the
	# values safe to embed as identifiers and literals below.
	[[ $db =~ ^[A-Za-z0-9_]{1,64}$ ]] || pentmax_bootstrap_fail "invalid database name"
	[[ $app =~ ^[A-Za-z0-9_]{1,32}$ ]] || pentmax_bootstrap_fail "invalid application user name"
	[[ $mig =~ ^[A-Za-z0-9_]{1,32}$ ]] || pentmax_bootstrap_fail "invalid migration user name"
	[[ ${app,,} != "${mig,,}" ]] || pentmax_bootstrap_fail "application and migration users must differ"
	[[ $host =~ ^[A-Za-z0-9._%:-]{1,255}$ ]] || pentmax_bootstrap_fail "invalid account host"

	local app_pw mig_pw
	app_pw=$(pentmax_bootstrap_secret "$app_file")
	mig_pw=$(pentmax_bootstrap_secret "$mig_file")
	[[ $app_pw != "$mig_pw" ]] || pentmax_bootstrap_fail "application and migration passwords must differ"

	local app_acct="'${app}'@'${host}'" mig_acct="'${mig}'@'${host}'"
	cat <<-SQL
		CREATE DATABASE IF NOT EXISTS \`${db}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
		ALTER DATABASE \`${db}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci;
		CREATE USER IF NOT EXISTS ${app_acct} IDENTIFIED BY '${app_pw}';
		ALTER USER ${app_acct} IDENTIFIED BY '${app_pw}';
		CREATE USER IF NOT EXISTS ${mig_acct} IDENTIFIED BY '${mig_pw}';
		ALTER USER ${mig_acct} IDENTIFIED BY '${mig_pw}';
		REVOKE ALL PRIVILEGES, GRANT OPTION FROM ${app_acct}, ${mig_acct};
		GRANT SELECT, INSERT, UPDATE, DELETE ON \`${db}\`.* TO ${app_acct};
		GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, DROP, INDEX, REFERENCES,
		      CREATE VIEW, SHOW VIEW, TRIGGER, LOCK TABLES ON \`${db}\`.* TO ${mig_acct};
	SQL
)

# pentmax_bootstrap_run: pipes stdin into the server as root.
pentmax_bootstrap_run() (
	set -euo pipefail
	if declare -F docker_process_sql >/dev/null; then
		# Sourced by docker-entrypoint.sh during initialization. Its helper
		# functions read unset positional parameters, so nounset is off here.
		set +u
		docker_process_sql --database=mysql
		return
	fi
	local root_pw
	if [[ -n ${MYSQL_ROOT_PASSWORD_FILE:-} ]]; then
		root_pw=$(<"$MYSQL_ROOT_PASSWORD_FILE")
	else
		root_pw=${MYSQL_ROOT_PASSWORD:-}
	fi
	[[ -n $root_pw ]] || pentmax_bootstrap_fail "MYSQL_ROOT_PASSWORD_FILE or MYSQL_ROOT_PASSWORD is required"
	root_pw=${root_pw//\\/\\\\}
	root_pw=${root_pw//\"/\\\"}
	# --defaults-extra-file must be the first option.
	mysql --defaults-extra-file=<(printf '[client]\npassword="%s"\n' "$root_pw") \
		--protocol=socket -uroot --database=mysql
)

pentmax_bootstrap_main() (
	set -euo pipefail
	local sql
	sql=$(pentmax_bootstrap_sql)
	pentmax_bootstrap_run <<<"$sql"
	echo "pentmax bootstrap: schema ${PENTMAX_DATABASE_NAME:-pentmax} and accounts ready"
)

pentmax_bootstrap_main
