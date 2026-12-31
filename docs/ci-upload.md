---
type: Guide
title: Upload SBOMs from CI
description: Upload CycloneDX SBOMs to a direct project from GitHub, GitLab, Gitea, Forgejo, Jenkins and other CI systems, on Linux and Windows.
---

# Upload SBOMs from CI

[Project overview](../README.md) · [Documentation index](../README.md#documentation)

`mosa-upload` uploads CycloneDX JSON SBOMs to a [direct project](adr/0038-project-sbom-modes.md). It is one file without dependencies for Linux and Windows, on x64 and arm64. You need a [direct project and an upload token](configuration.md#automation-users-and-sbom-upload-tokens). Store the token as a masked secret of the pipeline.

| CI system | Use |
| --- | --- |
| GitHub, Gitea, Forgejo | [The action](#github-gitea-and-forgejo) |
| GitLab | [A job](#gitlab) |
| Jenkins | [A stage](#jenkins) |
| Anything else | [The program](#any-other-system) |

Status on 2026-12-31: the program and the scripts were tested locally. The examples have not been run on the hosted systems.

Keep the upload in its own job where you can, so that the build and its dependencies cannot read the token.

## GitHub, Gitea and Forgejo

The same step works on Linux and Windows runners. On Gitea and Forgejo:

```yaml
- uses: https://git.baer.one/phbaer/mosa/actions/upload-sbom@<commit>
  with:
    files: out/*.cdx.json
    url: https://mosa.example.org
    project: Shop API
    version: ${{ github.ref_name }}
    token: ${{ secrets.MOSA_UPLOAD_TOKEN }}
```

GitHub loads actions only from GitHub, so there the first line names the [mirror](https://github.com/phbaer/mosa). The rest is the same:

```yaml
- uses: phbaer/mosa/actions/upload-sbom@<commit>
```

- **`<commit>`** is the full commit of a mosa release that has the action. A tag works too, but can be moved. The mirror has the same commits.
- **The program** is fetched from the release on `git.baer.one` that the action belongs to, without sign-in and also on GitHub, and checked against the SHA-256 of that release. Set `sha256` to pin the program itself; that value fits one system only. Set `downloads` for a mirror. A `mosa-upload` on the `PATH` of the runner is used without a download.
- **Linux jobs** need `curl` or `wget`. Other systems, such as macOS, have no build.

`files` takes one path or pattern per line. `source`, `retries`, `allow-unavailable` and `ca-file` match the [settings](#settings). The outputs are `result` (`stored`, `refused`, `invalid` or `unavailable`) and `uploads`, mosa's answers as one line of JSON for each stored SBOM. A failed download fails the step, also with `allow-unavailable`, and gives no `result`.

## GitLab

Set `MOSA_UPLOAD_TOKEN` as a masked and protected CI/CD variable, and protect the release tags. Take the SHA-256 from `SHA256SUMS` of the release.

```yaml
upload-sbom:
  image: alpine:3
  rules:
    - if: $CI_COMMIT_TAG
  variables:
    MOSA_URL: https://mosa.example.org
    MOSA_PROJECT: Shop API
    MOSA_VERSION: $CI_COMMIT_TAG
    PROGRAM: https://git.baer.one/phbaer/mosa/releases/download/v<release>/mosa-upload_linux_amd64
    PROGRAM_SHA256: <sha256>
  script:
    - wget -q -O /tmp/mosa-upload "$PROGRAM"
    - echo "$PROGRAM_SHA256  /tmp/mosa-upload" | sha256sum -c
    - chmod +x /tmp/mosa-upload
    - /tmp/mosa-upload bom.cdx.json
  allow_failure:
    exit_codes: [3]  # optional: an unreachable mosa does not fail the pipeline
```

On a Windows runner with PowerShell, use `mosa-upload_windows_amd64.exe` and its SHA-256, leave out `image`, and replace the script:

```yaml
  script:
    - Invoke-WebRequest -UseBasicParsing -Uri $env:PROGRAM -OutFile mosa-upload.exe
    - if ((Get-FileHash mosa-upload.exe).Hash -ne $env:PROGRAM_SHA256) { throw "wrong SHA-256" }
    - .\mosa-upload.exe bom.cdx.json
```

## Jenkins

Store the token as a **Secret text** credential, here `mosa-upload-token`. The simplest setup installs `mosa-upload` on the agents, in a folder on the `PATH`; otherwise fetch and check it in the stage as in the GitLab example.

```groovy
stage('Upload SBOM') {
    when { buildingTag() }
    environment {
        MOSA_URL = 'https://mosa.example.org'
        MOSA_PROJECT = 'Shop API'
        MOSA_VERSION = "${env.TAG_NAME}"
        MOSA_UPLOAD_TOKEN = credentials('mosa-upload-token')
    }
    steps {
        script {
            if (isUnix()) {
                sh 'mosa-upload bom.cdx.json'
            } else {
                bat 'mosa-upload bom.cdx.json'
            }
        }
    }
}
```

Keep the single quotes around the commands: with double quotes Jenkins puts values into the script text.

## Any other system

Download the file for your system from the mosa release, check it against `SHA256SUMS`, and run it:

```sh
export MOSA_URL=https://mosa.example.org MOSA_PROJECT="Shop API" MOSA_VERSION=1.4.0
mosa-upload bom.cdx.json      # MOSA_UPLOAD_TOKEN comes from the CI system
```

| System | File |
| --- | --- |
| Linux x64, any distribution | `mosa-upload_linux_amd64` |
| Linux arm64 | `mosa-upload_linux_arm64` |
| Windows x64 | `mosa-upload_windows_amd64.exe` |
| Windows arm64 | `mosa-upload_windows_arm64.exe` |

The mosa image has `mosa-upload` on its `PATH`.

## Settings

| Variable | Option | Meaning |
| --- | --- | --- |
| `MOSA_URL` | `--url` | Address of mosa, with its context path if it has one. `http` is refused except for the local host, unless `--allow-http` is given |
| `MOSA_PROJECT` | `--project` | Direct project, without `direct:` |
| `MOSA_VERSION` | `--version` | Project version |
| `MOSA_UPLOAD_TOKEN` | none | The token. There is no option for it, because command lines show in process lists and logs |
| `MOSA_UPLOAD_TOKEN_FILE` | `--token-file` | File that holds the token; used before `MOSA_UPLOAD_TOKEN` |
| `MOSA_FILES` | file names | SBOMs, one per line, when the command names none |
| `MOSA_SOURCE` | `--source` | Label shown with the upload; default `ci` |
| `MOSA_RETRIES` | `--retries` | Further attempts when mosa is busy or unreachable; default 4 |
| `MOSA_ALLOW_UNAVAILABLE` | `--allow-unavailable` | `true`: end with 0 instead of 3 |
| `MOSA_CA_FILE` | `--ca-file` | PEM file with a private certificate authority, trusted beside those of the system |

`--json` prints mosa's answers for later steps. Patterns such as `out/*.cdx.json` work in every shell, also on Windows. Each SBOM needs a root that the token covers. `HTTPS_PROXY` and `NO_PROXY` are respected.

| Exit code | Meaning |
| --- | --- |
| 0 | Every SBOM is stored |
| 1 | mosa refused an SBOM; the log has the reason. Repeating the job does not help |
| 2 | A setting, a file or the certificate of mosa is wrong |
| 3 | mosa was busy or unreachable through all attempts. Run the job again |

A retry is safe: an identical upload is stored once. Redirects are not followed, so the token goes only to the configured address.

## Without the program

```sh
curl --fail-with-body -X POST \
  -H "Authorization: Bearer $MOSA_UPLOAD_TOKEN" \
  -H "Content-Type: application/json" \
  --data-binary @bom.cdx.json \
  "https://mosa.example.org/api/direct/projects/Shop%20API/versions/1.4.0/sboms?source=ci/backend"
```
