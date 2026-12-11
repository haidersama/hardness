#!/usr/bin/env bash
# Build a signed APT repository from the release .deb files.
#
# usage: scripts/build-apt-repo.sh <dir-with-debs> <output-dir>
#
# Environment:
#   APT_GPG_PRIVATE_KEY  ASCII-armored secret key that signs the repository
#   APT_GPG_PASSPHRASE   its passphrase (leave empty for a key without one)
#
# Output layout (served at https://<owner>.github.io/hardness/apt):
#   hardness-archive-keyring.gpg      public key for apt's signed-by=
#   hardness-archive-keyring.asc      the same key, ASCII-armored
#   pool/main/h/hardness/*.deb
#   dists/stable/{Release,InRelease,Release.gpg}
#   dists/stable/main/binary-<arch>/Packages{,.gz}
#
# Needs apt-ftparchive (apt-utils), dpkg-deb and gpg.
set -euo pipefail

if [ "$#" -ne 2 ]; then
  echo "usage: $0 <dir-with-debs> <output-dir>" >&2
  exit 2
fi
src=$(cd "$1" && pwd)
out=$2
suite=stable
component=main

for tool in apt-ftparchive dpkg-deb gpg; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found" >&2; exit 1; }
done
if [ -z "${APT_GPG_PRIVATE_KEY:-}" ]; then
  echo "error: APT_GPG_PRIVATE_KEY is not set" >&2
  exit 1
fi

shopt -s nullglob
debs=("$src"/*.deb)
if [ "${#debs[@]}" -eq 0 ]; then
  echo "error: no .deb files in $src" >&2
  exit 1
fi

GNUPGHOME=$(mktemp -d)
export GNUPGHOME
trap 'rm -rf "$GNUPGHOME"' EXIT
printf '%s\n' "$APT_GPG_PRIVATE_KEY" | gpg --batch --quiet --import
fpr=$(gpg --batch --with-colons --list-secret-keys | awk -F: '$1 == "fpr" { print $10; exit }')
if [ -z "$fpr" ]; then
  echo "error: APT_GPG_PRIVATE_KEY does not contain a secret key" >&2
  exit 1
fi

sign() {
  printf '%s' "${APT_GPG_PASSPHRASE:-}" |
    gpg --batch --yes --pinentry-mode loopback --passphrase-fd 0 \
      --local-user "$fpr" --digest-algo SHA512 "$@"
}

rm -rf "$out"
pool="pool/$component/h/hardness"
mkdir -p "$out/$pool"
cp "${debs[@]}" "$out/$pool/"
cd "$out"

archs=()
while IFS= read -r arch; do
  archs+=("$arch")
done < <(for deb in "$pool"/*.deb; do dpkg-deb --field "$deb" Architecture; done | sort -u)

for arch in "${archs[@]}"; do
  dir="dists/$suite/$component/binary-$arch"
  mkdir -p "$dir"
  apt-ftparchive --arch "$arch" packages pool > "$dir/Packages"
  gzip -9nk "$dir/Packages"
done

# Write Release outside dists/ first so it does not list itself.
apt-ftparchive \
  -o APT::FTPArchive::Release::Origin=hardness \
  -o APT::FTPArchive::Release::Label=hardness \
  -o APT::FTPArchive::Release::Suite="$suite" \
  -o APT::FTPArchive::Release::Codename="$suite" \
  -o APT::FTPArchive::Release::Architectures="${archs[*]}" \
  -o APT::FTPArchive::Release::Components="$component" \
  -o APT::FTPArchive::Release::Description="hardness Linux hardening tool" \
  release "dists/$suite" > Release.tmp
mv Release.tmp "dists/$suite/Release"

sign --clearsign --output "dists/$suite/InRelease" "dists/$suite/Release"
sign --armor --detach-sign --output "dists/$suite/Release.gpg" "dists/$suite/Release"

gpg --batch --export "$fpr" > hardness-archive-keyring.gpg
gpg --batch --armor --export "$fpr" > hardness-archive-keyring.asc

echo "APT repository written to $(pwd): ${#debs[@]} package(s), architectures ${archs[*]}, key $fpr"
