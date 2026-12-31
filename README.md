# Aikido Device Protection — Binary Releases

This repository exists solely to host **Aikido Device Protection** binary releases. It publishes installer artifacts (`.msi` for Windows, `.pkg` for macOS, and `.deb` / `.rpm` / `.pkg.tar.zst` / `.apk` for Linux).

It serves as a transitional release channel until auto-updating clients migrate to the new distribution mechanism on versions **1.6.1 and later**.

## How releases work

Pushing a tag matching `v*` triggers the [Release from S3](.github/workflows/release-from-s3.yml) workflow, which:

1. Downloads `EndpointProtection.msi`, `EndpointProtection.pkg`, and Linux packages (`.deb` / `.rpm` / `.pkg.tar.zst` / `.apk`) from S3 for that tag, and the same set under the Noon brand (`NoonSecurity.msi`, `NoonSecurity.pkg`, and the `NoonSecurity-*` Linux packages, which have no `.apk`).
2. Creates a **draft** GitHub release with the installers attached.
