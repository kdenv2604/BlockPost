#!/bin/sh
set -eu
umask 077

app=/usr/local/libexec/blockpost-gateway
config=/usr/local/etc/blockpost-gateway
state=/var/db/blockpost-gateway
export PATH=/usr/local/bin:/usr/bin:/bin
export DOTNET_ROOT="$app/dotnet"
export BLOCKPOST_EXCHANGE_CONFIG="$config/exchange.json"
export BLOCKPOST_VAULT_DB="$state/keys.sqlite"
export BLOCKPOST_VAULT_SCOPE=blockpost-gateway-v1
export BLOCKPOST_VAULT_KEY_FILE="$config/vault.key"
unset BLOCKPOST_DIRECT_CONFIG BLOCKPOST_OUTBOUND_CONFIG
if [ -f "$config/direct.json" ]; then
    export BLOCKPOST_DIRECT_CONFIG="$config/direct.json"
fi
if [ -f "$config/outbound.json" ]; then
    export BLOCKPOST_OUTBOUND_CONFIG="$config/outbound.json"
fi

[ "$(id -un)" = blockpost ] || {
    printf 'Run this command as the blockpost service user.\n' >&2
    exit 1
}
cd "$app"
exec "$DOTNET_ROOT/dotnet" "$app/BlockPost.Gateway.dll" "$@"
