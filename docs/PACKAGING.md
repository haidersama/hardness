# Packaging & the APT repository

Each `vX.Y.Z` tag runs [release.yml](../.github/workflows/release.yml), which:

1. Builds `hardness` for `amd64` and `arm64`.
2. Packages it as a tarball, a `.deb` and an `.rpm` ([packaging/nfpm.yaml](../packaging/nfpm.yaml), built with [nfpm](https://nfpm.goreleaser.com/)). The packages install `/usr/bin/hardness` and create `/var/lib/hardness` (mode `0700`).
3. Publishes a GitHub Release with every file and `checksums.txt`.
4. Builds a signed APT repository from the `.deb` files ([scripts/build-apt-repo.sh](../scripts/build-apt-repo.sh)) and force-pushes it to the `gh-pages` branch. GitHub Pages serves it at `https://haidersama.github.io/hardness/apt`.

The repository always holds the packages of the latest release only. Pre-release tags (such as `v0.2.0-beta.1`) are published too; Debian sorts `0.2.0~beta.1` below `0.2.0`, so users move to the final release when it ships.

`go install github.com/haidersama/hardness@vX.Y.Z` needs no setup: the Go module proxy serves every tag, and the binary reports the tag as its version.

## One-time setup (maintainer)

Do this once, on a Linux machine or WSL, before the first release that should reach apt. Until it's done, releases still publish the packages, and the APT step is skipped with a warning.

**1. Create a signing key.** It only signs the repository, so it has no passphrase and doesn't expire:

```bash
export GNUPGHOME="$(mktemp -d)"
gpg --batch --pinentry-mode loopback --passphrase '' \
  --quick-gen-key "hardness APT repository <haidersama@users.noreply.github.com>" rsa4096 sign never
FPR="$(gpg --with-colons --list-secret-keys | awk -F: '$1=="fpr"{print $10; exit}')"
```

**2. Store it as a repository secret** with the GitHub CLI:

```bash
gpg --armor --export-secret-keys "$FPR" | gh secret set APT_GPG_PRIVATE_KEY --repo haidersama/hardness
```

If you give the key a passphrase instead, also set `APT_GPG_PASSPHRASE`.

**3. Back up the key, then delete the local copy.** Keep the exported secret key in a password manager or offline. If it's lost, users must download a new keyring file. Then run `rm -rf "$GNUPGHOME"`.

**4. Turn on GitHub Pages** after the first release has created the `gh-pages` branch: **Settings → Pages → Build and deployment → Deploy from a branch → `gh-pages` / `(root)`**. Or with the CLI:

```bash
gh api -X POST repos/haidersama/hardness/pages -f "source[branch]=gh-pages" -f "source[path]=/"
```

## Testing a package locally

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=0.0.0-test" -o dist/hardness .
HARDNESS_VERSION=0.0.0-test HARDNESS_ARCH=amd64 \
  go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.1 package -f packaging/nfpm.yaml -p deb -t dist/
dpkg-deb --info dist/*.deb && dpkg-deb --contents dist/*.deb
```

To try the repository itself, run `APT_GPG_PRIVATE_KEY="$(gpg --armor --export-secret-keys "$FPR")" bash scripts/build-apt-repo.sh dist site/apt` with a throwaway key, and point apt at `file:///path/to/site/apt`.

## Rotating the key

Generate a new key, replace the `APT_GPG_PRIVATE_KEY` secret and publish a release. Users then download the keyring file again (step 1 of the install instructions in the README).
