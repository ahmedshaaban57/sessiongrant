#!/bin/sh
# Container entrypoint for pacp.
#   controller [extra serve flags]  first start: seed a database + HTTPS cert in $PACP_DATA, then serve
#   agent [extra agent flags]       run an agent from the seed file the controller wrote
#   anything else                   passed straight to the pacp binary (e.g. "version", "demo")
set -eu
DATA=${PACP_DATA:-/data}
role=${1:-controller}
[ "$#" -gt 0 ] && shift

case "$role" in
controller)
	if [ ! -f "$DATA/pacp.db" ]; then
		if [ -n "${PACP_ADMIN_EMAIL:-}" ]; then
			echo "pacp: first start, making an empty setup for $PACP_ADMIN_EMAIL in $DATA"
			pacp init -dir "$DATA" -admin-email "$PACP_ADMIN_EMAIL" -admin-name "${PACP_ADMIN_NAME:-Administrator}" \
				-tls-hosts "${PACP_TLS_HOSTS:-}" -url "${PACP_URL:-https://127.0.0.1:8443}"
		else
			echo "pacp: first start, seeding $DATA (demo identities, tokens and an HTTPS certificate)"
			pacp seed -db "$DATA/pacp.db" -out "$DATA/seed.json" \
				-tls-dir "$DATA/tls" -tls-hosts "${PACP_TLS_HOSTS:-}" \
				-url "${PACP_URL:-https://127.0.0.1:8443}"
		fi
	fi
	exec pacp serve -db "$DATA/pacp.db" -tls-dir "$DATA/tls" -addr "${PACP_ADDR:-0.0.0.0:8443}" \
		-url "${PACP_URL:-}" "$@"
	;;
agent)
	seed=${PACP_SEED:-$DATA/seed.json}
	# The controller writes the seed file on its first start; wait for it briefly.
	i=0
	while [ ! -f "$seed" ] && [ "$i" -lt 60 ]; do sleep 1; i=$((i + 1)); done
	exec pacp agent -gateway "$seed" -listen "${PACP_AGENT_LISTEN:-0.0.0.0:8081}" \
		-backend "${PACP_BACKEND:-simulated}" "$@"
	;;
*)
	exec pacp "$role" "$@"
	;;
esac
