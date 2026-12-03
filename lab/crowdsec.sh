#!/bin/sh
set -eu

umask 077
mkdir -p /etc/crowdsec
cp -a /staging/etc/crowdsec/. /etc/crowdsec/
yq -i 'del(.api.server.online_client) | .api.server.listen_uri = "0.0.0.0:8080"' /etc/crowdsec/config.yaml
cscli machines add lab --auto --force
exec crowdsec -no-cs
