#!/bin/sh
# Certbot deploy hook for the link.pubapp.dev YeeBox deployment.
# Two certificates cover link.pubapp.dev under distinct Certbot lineages:
# - link.pubapp.dev -> /etc/yeebox/{fullchain,privkey}.pem
#   SAN must include both link.pubapp.dev and *.link.pubapp.dev.
#   Used by the device access listener (7443), Nginx management site and
#   wildcard business entry. Reloads yeebox (SIGHUP) and nginx.
# - link-boss       -> /etc/yeebox/admin/{fullchain,privkey}.pem
#   Used by the loopback admin backend behind Nginx (127.0.0.1:9443).
#   Restarts yeebox because the admin TLS certificate is loaded at startup.
# POSIX sh (dash compatible). Certbot sets RENEWED_DOMAINS and RENEWED_LINEAGE.
set -eu

CERT_NAME="$(basename "${RENEWED_LINEAGE:-}")"
case " ${RENEWED_DOMAINS:-} " in
  *" link.pubapp.dev "*) ;;
  *)
    echo "yeebox-cert-deploy: RENEWED_DOMAINS='${RENEWED_DOMAINS:-}' does not contain link.pubapp.dev" >&2
    exit 1
    ;;
esac
if [ "${CERT_NAME}" = "link.pubapp.dev" ]; then
  case " ${RENEWED_DOMAINS:-} " in
    *" *.link.pubapp.dev "*) ;;
    *)
      echo "yeebox-cert-deploy: RENEWED_DOMAINS='${RENEWED_DOMAINS:-}' must also contain *.link.pubapp.dev" >&2
      exit 1
      ;;
  esac
fi

case "$CERT_NAME" in
  link.pubapp.dev)
    DEST_DIR="/etc/yeebox"
    RELOAD_MODE="reload"
    ;;
  link-boss)
    DEST_DIR="/etc/yeebox/admin"
    RELOAD_MODE="restart"
    ;;
  *)
    echo "yeebox-cert-deploy: unsupported certificate lineage '${CERT_NAME:-}'; expected 'link.pubapp.dev' (access/Nginx) or 'link-boss' (admin backend)" >&2
    exit 1
    ;;
esac

LIVE_DIR="${RENEWED_LINEAGE}"
if [ ! -r "${LIVE_DIR}/fullchain.pem" ] || [ ! -r "${LIVE_DIR}/privkey.pem" ]; then
  echo "yeebox-cert-deploy: certificate files not found in ${LIVE_DIR}" >&2
  exit 1
fi

install -d -o root -g yeebox -m 0750 "${DEST_DIR}"
install -o root -g yeebox -m 0640 "${LIVE_DIR}/fullchain.pem" "${DEST_DIR}/fullchain.pem"
install -o root -g yeebox -m 0640 "${LIVE_DIR}/privkey.pem" "${DEST_DIR}/privkey.pem"

if systemctl is-active --quiet yeebox; then
  if [ "${RELOAD_MODE}" = "restart" ]; then
    if systemctl restart yeebox; then
      echo "yeebox-cert-deploy: installed ${CERT_NAME} certificate and restarted yeebox"
    else
      echo "yeebox-cert-deploy: ${CERT_NAME} certificate installed, but restart failed; check: journalctl -u yeebox" >&2
    fi
  else
    if systemctl reload yeebox; then
      echo "yeebox-cert-deploy: installed ${CERT_NAME} certificate and reloaded yeebox"
    else
      echo "yeebox-cert-deploy: ${CERT_NAME} certificate installed, but reload failed; check: journalctl -u yeebox" >&2
    fi
  fi
else
  echo "yeebox-cert-deploy: installed ${CERT_NAME} certificate"
fi

# Nginx serves the public management entry using /etc/yeebox/fullchain.pem.
if [ "${CERT_NAME}" = "link.pubapp.dev" ] && command -v systemctl >/dev/null 2>&1; then
  if systemctl is-active --quiet nginx; then
    if systemctl reload nginx; then
      echo "yeebox-cert-deploy: reloaded nginx"
    else
      echo "yeebox-cert-deploy: nginx reload failed; check: nginx -t && journalctl -u nginx" >&2
    fi
  fi
fi
