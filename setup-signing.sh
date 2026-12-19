#!/usr/bin/env bash
set -euo pipefail
for cmd in gh keytool openssl base64; do command -v "$cmd" >/dev/null || { echo "Missing: $cmd"; exit 1; }; done
gh auth status || { echo "Run gh auth login first."; exit 1; }
repo="takahide26/Snoop"
keydir="$HOME/.snoop-signing"
umask 077
mkdir -p "$keydir"
if [[ ! -f "$keydir/snoop.jks" && ! -f "$keydir/password" ]]; then
  if gh secret list --repo "$repo" | grep -q SNOOP_KEYSTORE_BASE64; then
    echo "Signing secret already exists. Restore your original signing key instead of replacing it."
    exit 1
  fi
  openssl rand -hex 24 > "$keydir/password"
  keytool -genkeypair -keystore "$keydir/snoop.jks" -storetype PKCS12 -alias snoop -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Snoop" -storepass:file "$keydir/password" -keypass:file "$keydir/password"
fi
test -s "$keydir/snoop.jks" && test -s "$keydir/password"
if gh secret list --repo "$repo" | grep -q SNOOP_KEYSTORE_BASE64; then
  echo "Signing secret already exists. Not replacing it."
else
  gh secret set SNOOP_KEY_PASSWORD --repo "$repo" < "$keydir/password"
  base64 < "$keydir/snoop.jks" | tr -d '\r\n' | gh secret set SNOOP_KEYSTORE_BASE64 --repo "$repo"
fi
gh workflow run release.yml --repo "$repo" --ref main -f publish=true
echo "Release: https://github.com/$repo/releases"
echo "Keep a private offline backup of $keydir."
