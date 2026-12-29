# VulnVerify

**A safe, evidence-first vulnerability triage and validation assistant.**

VulnVerify imports scanner findings, normalises them, performs a small set of non-invasive checks against explicitly scoped HTTP(S) targets, and produces a Markdown report.

> **Safety by design:** This MVP does not attempt SQL injection, XSS, authentication bypass, exploitation, fuzzing, or destructive tests. It only makes ordinary HTTP GET requests to targets explicitly listed in `scope.json`, and checks response security headers. Use it only on systems you own or are expressly authorised to assess.

## Features

- Import findings from JSON.
- Validate input structure and normalise severity/status.
- Enforce an explicit hostname allowlist.
- Perform low-impact HTTP GET checks only.
- Check common browser security headers.
- Preserve evidence, timestamps, and validation limitations.
- Export a Markdown report.
- Run unit tests using Python's standard library.

## Requirements

- Python 3.10+
- No third-party packages required.

## Quick start (macOS)

```bash
git clone https://github.com/YOUR_USERNAME/VulnVerify.git
cd VulnVerify

python3 -m venv .venv
source .venv/bin/activate

python main.py validate --findings samples/findings.json --scope scope.example.json --dry-run
```

The included `scope.example.json` uses `example.com` as a placeholder and is intentionally not a live testing scope.

## Configure an authorised scope

1. Copy the example:
   ```bash
   cp scope.example.json scope.json
   ```
2. Edit `scope.json` and add only hostnames you own or are authorised to test.
3. Keep `scope.json` local; it is ignored by Git.
4. Run a dry-run first:
   ```bash
   python main.py validate --findings samples/findings.json --scope scope.json --dry-run
   ```
5. Only after reviewing the targets, run:
   ```bash
   python main.py validate --findings samples/findings.json --scope scope.json
   ```

The validator refuses targets not explicitly listed in the scope file. Redirects are disabled to avoid silently following a target outside the approved scope. Requests use a short timeout and a descriptive User-Agent.

## Input format

See [`samples/findings.json`](samples/findings.json).

Each finding should include:
- `id`: unique identifier
- `type`: finding category
- `severity`: Critical, High, Medium, Low, or Informational
- `url`: target URL
- `description`: optional description
- `status`: optional workflow status

## CLI examples

```bash
# Validate and display findings without making network requests
python main.py validate --findings samples/findings.json --scope scope.example.json --dry-run

# Validate in-scope URLs and write a report
python main.py validate --findings samples/findings.json --scope scope.json --output reports/latest.md

# Parse and summarise only
python main.py summary --findings samples/findings.json
```

## Validation interpretation

A missing header is reported as **Observed** evidence, not automatically as a confirmed exploitable vulnerability. Header recommendations depend on application context. A present header does not prove the application is secure.

The MVP checks:
- `Strict-Transport-Security`
- `Content-Security-Policy`
- `X-Content-Type-Options`
- `Referrer-Policy`
- `Permissions-Policy`
- `X-Frame-Options` (or suitable `frame-ancestors` in CSP)

For HTTPS, it also records whether HSTS is present. It does not assess the correctness or effectiveness of policy values.

## Project structure

```text
VulnVerify/
├── core/
│   ├── parser.py
│   ├── scope.py
│   ├── validator.py
│   └── reporter.py
├── samples/
│   └── findings.json
├── tests/
│   ├── test_parser.py
│   ├── test_scope.py
│   └── test_validator.py
├── validators/
│   └── headers.py
├── .gitignore
├── main.py
├── requirements.txt
└── scope.example.json
```

## Roadmap

- [x] JSON finding ingestion and normalisation
- [x] Explicit scope allowlist
- [x] Safe HTTP header checks
- [x] Evidence-oriented Markdown reporting
- [ ] SARIF and additional scanner import formats
- [ ] HTML report output
- [ ] Local deliberately vulnerable training lab
- [ ] Optional LLM-assisted explanation (human-reviewed; never auto-confirms findings)

## Responsible use

You are responsible for obtaining written authorisation before testing. Do not add third-party targets to your scope without permission. Keep credentials, client data, tokens, internal hostnames, and private reports out of public repositories.

## License

MIT. See [LICENSE](LICENSE).
