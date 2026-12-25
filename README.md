<p align="center"><img src="assets/logo.svg" width="88" alt="Sigilscan logo"></p>

# Sigilscan

**Find the secrets before they travel.**

Sigilscan looks for leaked credentials in a folder, in everything a git repository remembers, or in what you are about to commit. It is one Go program with no Go dependencies. It never uses the network and never checks whether a credential still works.

![HTML report of a generated fixture repository](assets/report.png)

The seal on the report is broken when secrets were found, whole when none were, and only outlined when files could not be read. The page follows the light or dark setting of the system:

![The same report in the dark theme](assets/report-dark.png)

## What it does

- **Folders:** walks in parallel and honours nested `.gitignore` files, `.git/info/exclude` and `.sigilscanignore`. UTF-16 files, which PowerShell likes to write, are decoded.
- **Git history:** reads every commit reachable from any ref, including stashes, tags, merge edits and commit messages. Each file version is read once. A finding names the commit that introduced it and says whether it is still in `HEAD`.
- **Staged changes:** reports only secrets the commit would add, so an old finding does not block new work.
- **29 rules:** a keyword search picks the places worth a pattern match, then entropy, placeholder and format checks decide. GitHub, npm, Grafana, age and Bitcoin keys have a checksum that is verified.
- **Redaction everywhere:** text, JSON, SARIF and HTML output all hide secrets, including other secrets on the same line. Only `--reveal` shows them, and it is refused for SARIF and HTML.
- **HTML report:** one file that works offline, with a content policy that blocks every request.

## Build

You need Go 1.27 and, for the HTML report, Node 22 or newer.

```sh
npm --prefix ui ci
npm --prefix ui run build
go build -o bin/ ./cmd/sigilscan
```

Without the two `npm` steps everything works except `--report html`, which then says what is missing. Scanning git needs `git` 2.31 or newer on the `PATH`.

## Use

```sh
sigilscan dir .
sigilscan git . --report html=report.html --report sarif=report.sarif
sigilscan git . --range main..HEAD
sigilscan staged
```

Real output for a generated repository where a token was committed and later deleted:

```
critical  npm access token
          npm-token-000.go:3:19
          registryAuth := "npm_••••••••"
          npm-token, high confidence, checksum valid, since 31e15bd3ac by Demo Author, gone from HEAD, still in history

1 secret found in 2 commits and 1 file version (117 B) in 100ms
```

| Exit code | Meaning |
| --- | --- |
| 0 | No secrets |
| 1 | Secrets found |
| 2 | Wrong usage, or the scan failed |
| 3 | No secrets found, but some files could not be read |

`sigilscan help` lists every option and `sigilscan rules` lists every rule.

### Pre-commit hook

```sh
sigilscan hook install
```

This writes one `pre-commit` file into the repository you run it in, and `sigilscan hook uninstall` removes it. It never replaces a hook it did not write, and it refuses when `core.hooksPath` points outside the repository. The hook holds the full path of the program, so install it again after moving the program.

### Living with findings

- **One line:** write `sigilscan:allow` on it, or `sigilscan:allow=rule-id`. Use `sigilscan:allow-next-line` on the line above.
- **Existing findings:** `sigilscan dir . --write-baseline baseline.json`, then pass `--baseline baseline.json`. A changed secret in the same file is reported again.
- **Project settings:** put `.sigilscan.json` in the folder you scan. Reports mention what it excludes or turns off. Use `--no-config` when you do not trust the folder.

```json
{
  "exclude": ["testdata/"],
  "disableRules": ["stripe-test-key"],
  "allowPatterns": ["^demo_"],
  "rules": [
    { "id": "acme-key", "keywords": ["acme-"], "pattern": "ACME-([0-9]{8})", "secretGroup": 1, "severity": "high" }
  ]
}
```

A baseline holds no secrets. For rules whose values people choose, such as passwords, a fingerprint keeps only 16 bits of the hash, so it cannot confirm a guess. The price is that a changed password has a 1 in 65,536 chance of looking unchanged.

## Measured

**These accuracy numbers are synthetic.** `go run ./cmd/sigileval` generates a labelled corpus and scans it. The author of the rules wrote the corpus and fixed rules while looking at it, so read the numbers as a regression check, not as a forecast for your code.

| Seed | Planted | Found | False alarms | Precision | Recall |
| --- | --- | --- | --- | --- | --- |
| 101 | 1,480 | 1,237 | 76 | 94.2% | 83.6% |
| 102 | 1,480 | 1,239 | 71 | 94.6% | 83.7% |
| 103 | 1,480 | 1,240 | 75 | 94.3% | 83.8% |

- **Missed:** 240 of the 1,480 are planted in forms no rule covers: base64 in Kubernetes manifests, XML elements, prose, literals split in two, passwords under eight characters, and names that do not suggest a secret. All 240 are missed, along with up to three ordinary values per run.
- **False alarms:** random values under names such as `next_page_token` and `credential_id`.

**Speed:** 280 MiB of generated code-like text in 300 files took 0.32 to 0.35 s with `--workers 3`, and 10,350 small files took 0.27 to 0.34 s. This was a shared 24-core Windows 11 machine with the files already in the disk cache.

## Test

```sh
go vet ./...
go test ./...
npm --prefix ui run lint
npm --prefix ui test
```

The Go tests compare ignore rules with `git check-ignore`, make real commits against the installed hook, and check that no network package is linked. Tokens are assembled while the tests run, so none are stored here.

Fuzz one target for a limited time, and drive a finished report in Microsoft Edge:

```sh
go test ./internal/detect -run '^$' -fuzz FuzzScan -fuzztime 60s
npm --prefix ui run e2e -- findings.html clean.html scan.json
```

The other fuzz targets are `FuzzMatch` in `internal/ignore` and `FuzzParseLog` in `internal/gitscan`. The end-to-end script takes a report with findings, a report without any, and a JSON report with findings. Give absolute paths.

## Limits

- A clean result is not proof. See the missed forms above.
- GitHub and npm do not publish a full checksum specification. The check follows the known community description, so a token that fails it is kept as low confidence instead of being dropped. Such findings are hidden by default and counted in the summary; show them with `--min-confidence low`.
- A folder scan skips a file that `.gitignore` lists even if git tracks it. Use the git scan or `--no-ignore` for those.
- Files over 10 MiB, binary files, archives and symbolic links are not scanned. The first two are counted in the report.
- Git scans cover reachable commits only, not objects left behind by a rebase. Shallow and partial clones are scanned as far as they go, and the report says so.
- Fingerprints include the path, so a moved file needs a new baseline entry.
- The race detector was not run, because it needs a C compiler and none was available.
- Built and tested on Windows. The Linux build passes `go vet` but was not run.
