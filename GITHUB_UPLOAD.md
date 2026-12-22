# Upload Dragon to GitHub

This directory is prepared as a GitHub repository. The generated executables are intentionally excluded from the source repository; the release workflow builds and publishes them when you push a version tag.

## 1. Create the GitHub repository

On GitHub, create a new repository named `dragon` under the `Th3BlackHol3` account. For a clean first push, do not initialize it with a README, license, or `.gitignore` because those files are already included here.

If you choose a different owner or repository name, replace the remote URL in the commands below.

## 2. Push the source project

Run these commands from the root of this project directory:

```bash
git init
git add .
git status
git commit -m "Prepare Dragon v1.1.0 for GitHub"
git branch -M main
git remote add origin https://github.com/Th3BlackHol3/dragon.git
git push -u origin main
```

Review `git status` before committing. Do not add customer target lists, credentials, scan output, or private payload collections.

## 3. Publish v1.1.0 release binaries

After the source has been pushed and the default branch is configured, create and push the release tag:

```bash
git tag -a v1.1.0 -m "Dragon v1.1.0"
git push origin v1.1.0
```

The workflow in `.github/workflows/release.yml` will run tests and `go vet`, build standalone binaries for Linux amd64/arm64, Windows amd64, and macOS amd64/arm64, calculate SHA-256 checksums, and create a GitHub Release with those assets.

You can monitor the run in the repository's **Actions** tab. If the workflow fails, fix the issue and push a corrected tag (or delete and recreate the tag before publishing, if no public release has been distributed).

## 4. Configure the repository

Recommended repository settings:

- Add the description: `Go-based web input security testing framework for authorized XSS, SSRF, blind callback, and user-defined command-injection assessment.`
- Add topics: `golang`, `security-testing`, `web-security`, `dast`, `xss`, `ssrf`, `security-tools`, `penetration-testing`.
- Enable private vulnerability reporting under **Settings → Security → Advisories**, where available.
- Protect the default branch and require CI checks before merging pull requests.
- Review release assets and checksums before announcing a release.

The GitHub Actions workflows use the official checkout, setup-go, and upload-artifact actions, and the release workflow uses softprops' GitHub Release action. Review workflow permissions and action updates periodically.
