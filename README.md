# NoSignalMaps Community UI Directory

Federated, Git-PR-curated marketplace index for **NoSignalMaps Custom UIs** — modeled after Obsidian Community Plugins, Home Assistant HACS, and Homebrew Taps.

Creators host their own Custom UI repositories on GitHub (or Forgejo / GitLab). This repository validates submitted manifests via CI and publishes a single Ed25519-signed static index (`v1/directory.json`) consumed by the NoSignalMaps iOS, Android, and Desktop Viewer apps (`https://ui.nosignalmaps.com/v1/directory.json` and local Desktop `/api/catalog/ui-directory.json`).

## Repository Layout

```text
nosignal-ui-directory/
├── entries/                         # One JSON file per published UI (<id>.json)
├── schema/
│   └── ui-profile.v1.schema.json    # JSON Schema (draft 2020-12) for nosignalmaps.ui-profile.v1
├── scripts/
│   ├── validate_and_build.py        # Zero-dep validator, WCAG/security linter & directory compiler
│   └── sign_directory.mjs           # Zero-dep Node 18+ Ed25519 keygen / sign / verify tool
├── templates/
│   └── creator-repo-starter/        # Copy into your own GitHub repo to publish a UI
├── tests/
│   └── test_directory_pipeline.py   # Validation, contrast, security & signing tests
└── .github/
    ├── PULL_REQUEST_TEMPLATE.md
    └── workflows/
        ├── validate-pr.yml          # Automated PR check
        └── publish-directory.yml    # Builds, signs & deploys dist/v1/directory.json
```

## Quick Commands

```bash
# Validate every entry in entries/ (no build output)
python3 scripts/validate_and_build.py --check

# Validate and compile dist/v1/directory.json
python3 scripts/validate_and_build.py --output dist/v1/directory.json --seq 1

# Optionally verify live remote manifestUrl hashes
python3 scripts/validate_and_build.py --check --verify-remote

# Generate an Ed25519 publisher keypair (store private PEM in CI secrets only!)
node scripts/sign_directory.mjs keygen --out-priv secrets/ui-dir-ed25519.pem --out-pub secrets/ui-dir-ed25519.pub

# Sign & verify the compiled directory
node scripts/sign_directory.mjs sign --in dist/v1/directory.json --out dist/v1/directory.json --key-file secrets/ui-dir-ed25519.pem
node scripts/sign_directory.mjs verify --in dist/v1/directory.json --pubkey "$(cat secrets/ui-dir-ed25519.pub)"

# Run automated tests
pytest -q tests/
```

## Installing Any UI in NoSignalMaps

- **Browse the Directory (iOS & Android):** Open **`More → Custom UIs & Community Directory`**, tap **Install** on any entry, and switch to it anytime from the top-right profile dropdown.
- **Browse the Directory (Desktop Viewer):** Open the **`Community UIs`** drawer in the offline Desktop Viewer (served locally via `/api/catalog/ui-directory.json` on the Mission Slicer / local node) to preview and activate any validated profile.
- **Direct from a Creator's Repo:** Paste `owner/repo` (or `owner/repo@v1.0.0`, or a GitHub `blob/` URL) into the **Install** bar.
- **Private / Club / SAR Team Directory:** Fork this repo, customize `entries/`, deploy `dist/v1/directory.json` to your own HTTPS or local LAN host, and paste that URL into **`Community Directory` → `Refresh`**.
- **Offline Trailhead Sharing:** Tap **QR** on any installed UI to share a compact `< 400 B` `nosignalmaps://ui?v=1&c=…` code that works with zero cell signal.

See [CONTRIBUTING.md](CONTRIBUTING.md) to submit a Custom UI.
