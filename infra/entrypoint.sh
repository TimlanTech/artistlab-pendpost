#!/bin/sh
set -eu
export PENDPOST_AUTH_TOKEN="$(cat /run/secrets/gateway_token)"
export ARTISTLAB_GATEWAY_SECRET="$(cat /run/secrets/artistlab_gateway_secret)"
exec node server.mjs
