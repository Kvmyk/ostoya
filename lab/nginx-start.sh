#!/bin/sh
# Starts a lab nginx with a fresh self-signed certificate whose DNS SAN is the
# Compose service name, and publishes the public certificate (never the key)
# in the lab-tls volume so the itest runner can trust it.
set -eu

: "${LAB_NAME:?LAB_NAME must name this service}"

umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 \
    -subj "/CN=${LAB_NAME}" -addext "subjectAltName=DNS:${LAB_NAME}" \
    -keyout /run/nginx.key -out /run/nginx.crt
chmod 0644 /run/nginx.crt

install -m 0644 /run/nginx.crt "/lab/tls/.${LAB_NAME}.tmp"
mv "/lab/tls/.${LAB_NAME}.tmp" "/lab/tls/${LAB_NAME}.crt"

exec nginx -g 'daemon off;'
