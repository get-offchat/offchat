# Releasing

Pushing a tag `vX.Y.Z` runs [`release.yml`](.github/workflows/release.yml), which:

1. checks that the tag matches a `## [X.Y.Z]` section in `CHANGELOG.md`;
2. builds the binaries for macOS, Linux and Windows (amd64, arm64) with GoReleaser, publishes them with
   checksums on the GitHub release (notes from the CHANGELOG), attests their provenance, and updates the
   Homebrew tap `get-offchat/homebrew-tap`;
3. builds the `linux/amd64` and `linux/arm64` image with an SBOM and provenance and pushes
   `ghcr.io/get-offchat/offchat:X.Y.Z` and `:X.Y`.

Running the workflow by hand is a dry run: it builds everything and publishes nothing.

## One-time setup

- **Homebrew tap**: the repository `get-offchat/homebrew-tap`, with a deploy key that may write. Its
  private key is the secret `HOMEBREW_TAP_DEPLOY_KEY` of this repository (no personal token is used).
- **GitHub**: the environment `release` (Settings → Environments), limited to tags `v*`, optionally with a
  required reviewer.
- **GHCR**: after the first release, make the `offchat` package public.

## Every release

1. Move the entries under `## [Unreleased]` in `CHANGELOG.md` to `## [X.Y.Z] - YYYY-MM-DD` and update the
   links at the bottom. Breaking the protocol needs a new minor version while 0.x, a major one after.
2. Commit, push, wait for CI to pass on that commit, then tag it:
   ```sh
   git tag -a vX.Y.Z -m vX.Y.Z && git push origin vX.Y.Z
   ```
3. Watch the Release workflow. Afterwards check `brew install get-offchat/tap/offchat`, `install.sh` and
   `docker pull ghcr.io/get-offchat/offchat:X.Y.Z`.

## Dependencies

Dependabot opens weekly pull requests for Go modules, GitHub Actions, the base images and the e2e
package.
