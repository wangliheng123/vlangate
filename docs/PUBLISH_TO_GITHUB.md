# Publish VLANGate to GitHub

Canonical repository: https://github.com/wangliheng123/vlangate

## 1. Create the repository

Create a public repository named `vlangate` under the `wangliheng123` account. Do not ask GitHub to initialize a README, `.gitignore`, or license; these files are included in the source tree. The repository license is defined by the committed Apache-2.0 `LICENSE` file.

Suggested description:

> Linux multi-tenant VPN gateway controller using 802.1Q VLANs, network namespaces, and per-environment VPN instances.

Suggested topics are listed in `GITHUB_REPOSITORY_METADATA.md`.

## 2. Verify the source

The canonical Go module path is `github.com/wangliheng123/vlangate`. Before publishing, run:

```bash
grep '^module ' go.mod
gofmt -w cmd internal
make test
make race
make vet
make check-shell
make check-source
```

Never commit a deployment directory, `.ovpn` profile, private key, CA material, setup token, runtime state/database, or production configuration.

## 3. Initialize and push the repository

```bash
git init -b main
git add .
git diff --cached --check
git status --short
git commit -m "Initial public release"
git remote add origin https://github.com/wangliheng123/vlangate.git
git push -u origin main
```

Review the staged files and commit before pushing. If the remote repository was initialized with a README or license, fetch and merge that initial commit rather than force-pushing over it.

## 4. Configure repository settings

1. Set `main` as the default branch.
2. Require pull requests for changes to `main`.
3. Require CI, race, and vulnerability-scan checks before merge.
4. Enable Dependabot alerts and secret scanning where available.
5. Enable private vulnerability reporting / GitHub Security Advisories.
6. Disable force pushes and branch deletion on `main`.
7. Review the repository's license display and trademark notice.

## 5. Publish the initial release

After reviewing the source, license, security posture, and test evidence, create the initial release tag:

```bash
git tag -s v0.1.0 -m "VLANGate 0.1.0"
git push origin v0.1.0
```

The Release workflow verifies that the tag matches `VERSION`, runs checks, builds Linux amd64/arm64 archives, and publishes SHA-256 checksums.

## Release statement

Describe this as the initial public release. Do not claim that it has completed an independent security audit or full end-to-end validation on every supported network and client platform unless that evidence is available.
