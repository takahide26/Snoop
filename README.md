# Snoop
A local Android Bluetooth HCI packet analyzer with a dark minimalist UI.

## 0.1.0
- Import raw BTSnoop (H4/HCI), Android bug-report ZIP or BTSNOOZ v1/v2 text summaries.
- Show HCI commands/events, ACL and unfragmented fixed-channel ATT operations, TX/RX, timestamps, connection & characteristic handles, request UUIDs and raw hex.
- Filter ATT/TX/RX or search text and hex. Inspect and copy frames.
- Export original HCI capture or decoded LOG/CSV. No networking or automatic upload.
- Shizuku UserService attempts read-only access to recognized HCI log locations. If denied, import a bug report instead.

Android itself records HCI snoop. Enable full Bluetooth HCI logging in Developer options and restart Bluetooth; perform the session, then read HCI or generate/import a bug report. Some devices store only filtered summaries; the app cannot recover missing traffic. Shizuku shell access depends on ROM/SELinux. This version does not reassemble ACL fragments, map devices to connection handles, decode all GATT UUID discovery responses, or capture directly in real time. Exports contain all decoded packets, regardless of filters. Raw export preserves the imported binary or reconstructs it from a summary; may include Bluetooth private data. Keep actual captures out of public repositories.

## Build
JDK 17, Gradle 8.9, Android SDK 35.
```
bash tests/run.sh
gradle :app:assembleDebug
```
For a public GitHub repo with signed release builds using your own persistent key, run `bash bootstrap-repo.sh` from a shell with gh authenticated to your GitHub account, Git, JDK, and OpenSSL. It creates a new public Snoop repo, sets signing secrets, pushes source, and tags v0.1.0. Never commit the private key. Back up the private signing directory. Future upgrades must preserve applicationId and signing certificate, and increment versionCode before tagging.

The release workflow publishes tagged signed APKs and provides a short-lived build artifact on main. In-app OTA is not implemented yet.

For the existing takahide26/Snoop repository, run `bash setup-signing.sh` once from a local authenticated GitHub CLI environment to configure a stable private signing key and dispatch the initial signed release. CI on main checks compilation even before signing is configured, but does not publish a debug-signed APK.
