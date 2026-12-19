#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for cmd in gh git keytool openssl base64; do command -v "$cmd" >/dev/null || { echo "Missing: $cmd"; exit 1; }; done
gh auth status || { echo "Run gh auth login first."; exit 1; }
owner=$(gh api user --jq .login)
repo="$owner/Snoop"
if gh repo view "$repo" >/dev/null 2>&1; then
  echo "$repo already exists. This bootstrap will not overwrite it."
  exit 1
fi
keydir="$HOME/.snoop-signing"
umask 077
mkdir -p "$keydir"
if [[ ! -f "$keydir/snoop.jks" && ! -f "$keydir/password" ]]; then
  openssl rand -hex 24 > "$keydir/password"
  keytool -genkeypair -keystore "$keydir/snoop.jks" -storetype PKCS12 -alias snoop -keyalg RSA -keysize 3072 -validity 10000 -dname "CN=Snoop" -storepass:file "$keydir/password" -keypass:file "$keydir/password"
fi
test -s "$keydir/snoop.jks" && test -s "$keydir/password"
git init -b main
git add .
git commit -m "Initial Snoop 0.1.0"
gh repo create "$repo" --public --source=. --remote=origin
base64 < "$keydir/snoop.jks" | tr -d '\r\n' | gh secret set SNOOP_KEYSTORE_BASE64 --repo "$repo"
gh secret set SNOOP_KEY_PASSWORD --repo "$repo" < "$keydir/password"
git tag v0.1.0
git push -u origin main
git push origin v0.1.0
echo "Release: https://github.com/$repo/releases"
echo "Keep a private offline backup of $keydir for all future updates."
