#!/bin/sh
set -eu

body=$(curl --fail --silent --show-error --max-time 5 --noproxy '' \
    --proxy http://127.0.0.1:18448 --proxytunnel \
    http://service.blockpost.test:8080/health)
test "$body" = 'BlockPost demo OK'
printf '%s\n' "$body"
