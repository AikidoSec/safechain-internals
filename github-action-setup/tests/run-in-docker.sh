#!/usr/bin/env bash
# Runs tests/test.sh in throwaway containers for each supported image family.
#
#   github-action-setup/tests/run-in-docker.sh [image...]
#
# BASE_REF is the last commit before debug-logs; off mode must print exactly
# what install.sh printed there.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
action=$(dirname "$here")
base_ref=${BASE_REF:-64d8086efc8ecf88c1908cde02d20f4a69a5ba25}
images=("$@")
[ "${#images[@]}" -gt 0 ] || images=(debian:12-slim ubuntu:24.04 rockylinux:9)

base=$(git -C "$action" show "$base_ref:github-action-setup/install.sh")

status=0
for image in "${images[@]}"; do
    echo "== $image"
    # The old script goes in on stdin: Docker Desktop may not share the temp dir.
    docker run --rm -i --network none -v "$action:/action:ro" \
        -e ACTION_DIR=/action -e BASE_SCRIPT=/base-install.sh "$image" \
        bash -c 'cat >/base-install.sh && exec bash /action/tests/test.sh' <<<"$base" || status=1
done
exit "$status"
