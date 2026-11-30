#!/bin/bash
# Proxy mode never creates the ACME webroot, so certbot would fail without it.
set -euo pipefail
source "$DEPLOY_HOME/lib/common.sh"

webroot="${LETSENCRYPT_WEBROOT:-/var/www/${APP_NAME}}"
remote_exec "sudo mkdir -p '${webroot}' && sudo chown www-data:www-data '${webroot}'"
