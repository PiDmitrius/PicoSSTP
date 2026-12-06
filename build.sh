#!/bin/sh
# usage: sh build.sh [GRADLE_TASK...]
# Builds in Docker and copies APKs, test results and reports to out/. PICOSSTP_CONFIG names the build input
# directory (default ~/.config/picosstp, see README); PICOSSTP_LIVE_INPUT names the five-line file
# for LiveServerTest.
set -eu
cd "$(dirname "$0")"
config=$(realpath "${PICOSSTP_CONFIG:-$HOME/.config/picosstp}")
for name in client.jks password; do
    test -s "$config/$name" || { echo "missing $config/$name" >&2; exit 1; }
done
docker build -q -t picosstp-build docker >/dev/null
docker run --rm -v picosstp-gradle-cache:/cache picosstp-build chown "$(id -u):$(id -g)" /cache
mkdir -p out
rm -rf out/apk out/test-results out/reports
[ $# -gt 0 ] || set -- :app:testDebugUnitTest :app:lintRelease :app:assembleRelease
live=
if [ -n "${PICOSSTP_LIVE_INPUT:-}" ]; then
    live="-v $(realpath "$PICOSSTP_LIVE_INPUT"):/live/input:ro"
    set -- "$@" -Ppicosstp.live=/live/input
fi
exec docker run --rm --user "$(id -u):$(id -g)" $live -e HOME=/tmp \
    -e GRADLE_USER_HOME=/cache -v picosstp-gradle-cache:/cache \
    -v "$config:/signing:ro" -v "$PWD:/source:ro" -v "$PWD/out:/artifacts" \
    picosstp-build sh -c '
        set -eu
        mkdir /tmp/project
        tar -C /source --exclude=./.git --exclude=./out --exclude=./.gradle --exclude=./build \
            --exclude=./app/build -cf - . | tar -C /tmp/project -xf -
        cd /tmp/project
        status=0
        gradle --no-daemon --console=plain "$@" || status=$?
        for dir in test-results reports outputs/apk; do
            if test -d app/build/$dir; then
                cp -R app/build/$dir /artifacts/
            fi
        done
        exit $status
    ' sh "$@"
