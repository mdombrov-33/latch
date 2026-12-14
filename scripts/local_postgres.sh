#!/bin/sh
set -eu

if [ -n "${DOCKER_CONTEXT:-}" ] || [ -z "${DOCKER_HOST:-}" ]; then
    endpoint=$(docker context inspect --format '{{.Endpoints.docker.Host}}')
else
    endpoint=$DOCKER_HOST
fi

case "$endpoint" in
    unix:///*) ;;
    *) echo "The disposable cluster requires a local Unix Docker socket" >&2; exit 1 ;;
esac
unset DOCKER_CONTEXT DOCKER_HOST

compose() {
    docker --host "$endpoint" compose -f infra/compose.yaml --profile local-db "$@"
}

case "$1" in
    up)
        compose up -d --wait --wait-timeout 60 postgres
        compose exec -T postgres psql -X -q -v ON_ERROR_STOP=1 \
            -U postgres -d postgres -f /opt/latch/bootstrap.sql
        compose --profile local-identity up -d --wait --wait-timeout 150 keycloak
        ;;
    down) compose --profile local-identity down ;;
    *) echo "Expected up or down" >&2; exit 2 ;;
esac
