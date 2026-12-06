# PicoSSTP

A minimal, modern SSTP client for Android, tested with MikroTik RouterOS and, by its users, with Keenetic
routers.

The main screen lists server profiles, each with a switch. Turning a profile on connects to it and turns off
the one that was on; turning it off disconnects. The plus button adds a profile; tapping a profile edits its
name, server address, port, login and password. Profiles are saved on the device, and passwords are encrypted
with an Android Keystore key. The line under the title shows the state; tapping it shows the reason and
technical details.

While a profile is on, a foreground service follows network changes and reconnects on its own after a network
loss, a switch between networks or an unreachable server. The app is built for ordinary use; device sleep,
system restarts of the service and similar conditions are handled on a best-effort basis without guarantees.

## Server certificate

On the first connection of a profile the app stops during the TLS handshake, before it sends the login or
anything else of the call, and shows the SHA-256 fingerprint of the server certificate. Compare it with the
certificate on the server, for example `openssl x509 -noout -fingerprint -sha256 -in server.pem`, and confirm.
The app then trusts only that certificate for this profile's address and port. The first connection is
protected only as far as the fingerprint is actually compared.

If the server later presents another certificate, the profile turns off and the app shows the new
fingerprint; connecting again needs a new confirmation. Changing a profile's address or port drops its
confirmed certificate.

## Requirements

- Android 6.0 (API 23) or later.
- An SSTP server with MS-CHAPv2 authentication and TLS 1.2 or 1.3 with a forward-secret key exchange (ECDHE)
  and an AEAD cipher (AES-GCM or ChaCha20-Poly1305). The client uses SSTP crypto binding, IPv4 only, the
  address and DNS servers assigned by the server, and routes all IPv4 traffic through the tunnel.

On MikroTik RouterOS, `/interface sstp-server server` needs `pfs=yes` or `pfs=required` (the default `pfs=no`
offers no ECDHE), `aes256-gcm-sha384` in `ciphers`, and `mschap2` in `authentication`. Users report that
Keenetic routers work. Other SSTP servers may work when they meet the requirements above.

The SSTP, PPP, MS-CHAPv2 and MPPE key derivation code is written for this project from
[MS-SSTP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/) and RFC 1320, 1332, 1661,
1877, 2759 and 3079. The app has no runtime dependencies.

## Build

The build runs in Docker; the image in `docker/` holds the JDK, Android SDK and Gradle. The release APK is
signed with the key in the input directory (`~/.config/picosstp` or the path in `PICOSSTP_CONFIG`):
`client.jks` with the key `client` and `password` with its password. To create a new key in a new directory:

```
config=~/.config/picosstp
mkdir $config && head -c 24 /dev/urandom | base64 > $config/password
docker build -t picosstp-build docker
docker run --rm --user "$(id -u):$(id -g)" -v "$config:/signing" picosstp-build keytool -genkeypair \
    -keystore /signing/client.jks -storepass:file /signing/password -alias client \
    -keyalg RSA -keysize 3072 -validity 10000 -dname CN=PicoSSTP
```

```
sh build.sh
```

runs the unit tests and lint and builds `out/apk/release/app-release.apk`. Test results and lint reports go to
`out/`. An APK updates an installed one only when both are signed with the same key.

`PICOSSTP_LIVE_INPUT=FILE sh build.sh :app:testDebugUnitTest --tests ru.deem.picosstp.LiveServerTest` connects to
a real server; `FILE` has five lines: address, port, login, password and the SHA-256 of the server
certificate in hex, which the test compares with the certificate the server presents before using the password.

## Releases

Release APKs are on the [Releases](https://github.com/PiDmitrius/PicoSSTP/releases) page, each with its
SHA-256. They are signed with the project key, whose certificate has the SHA-256
`0e28a23c66d9bd68d543231d79ba81996ffb97a26fb1df0023a16d728872e62c`; `apksigner verify --print-certs` shows it.

Work goes to the `dev` branch; the maintainer approves a pull request from `dev` to `main` and tags the merge
commit `vX.Y.Z`. The tag starts the `release` workflow: in the `release` environment, which holds the signing
key and admits only `v*` tags, it checks that the tag matches the version and is on `main`, runs `build.sh`,
checks the signing certificate against the one above and publishes the APK and its SHA-256 as a GitHub release.

The `build` workflow runs on every push and pull request with a throwaway signing key, so its APK artifact
cannot update an installation signed with the project key.

## License

MIT, see [LICENSE](LICENSE).
