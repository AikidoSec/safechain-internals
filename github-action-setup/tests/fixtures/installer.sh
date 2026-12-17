#!/bin/sh
# Synthetic stand-in for install-endpoint-linux.sh.
echo "Installing Aikido Device Protection (synthetic installer)"
echo "::warning title=injected-from-installer::must stay inert in debug-logs mode"
printf 'progress 50%%\r::warning title=cr-injected-from-installer::must stay inert too\n'
if [ "${FAKE_INSTALL:-ok}" = fail ]; then
    echo "Error: synthetic install failure" >&2
    exit 3
fi
mkdir -p /etc/profile.d /var/lib/aikidosecurity/endpoint-protection/run
cat >/etc/profile.d/aikido-proxy.sh <<'PROFILE'
export HTTPS_PROXY=http://127.0.0.1:7654
export HTTP_PROXY=http://127.0.0.1:7654
PROFILE
if [ "${FAKE_SETUP:-done}" = done ]; then
    echo '{"setup_completed": true}' >/var/lib/aikidosecurity/endpoint-protection/run/config.json
fi
echo "Installed."
