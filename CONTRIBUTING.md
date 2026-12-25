# Contributing a Custom UI

Thank you for building a Custom UI for NoSignalMaps! All community UIs stay owned by their creators in their own Git repositories—this directory only indexes validated metadata and declarative profiles.

## Submission Checklist

1. **Host your own repo** containing `nosignal-ui.json` at the repo root (copy from `templates/creator-repo-starter/`).
2. **Use a declarative schema:** `nosignalmaps.ui-profile.v1` (or legacy `openmapzim.ui-profile.v1`). No executable JavaScript or external network calls are permitted in Tier 1 directory entries.
3. **Add `entries/<id>.json`** where the filename stem matches both `entry.id` and `profile.id` (regex `^[a-z0-9][a-z0-9_-]{1,47}$`).
4. **Meet accessibility & field-ergonomics floors:**
   - Body text contrast (`tokens.textPrimary` vs `tokens.bgPanel`): **`>= 4.5:1`** (WCAG AA).
   - Accent contrast (`tokens.accent` vs `tokens.bgPanel`): **`>= 3.0:1`**.
   - Touch targets: **`>= 44 px`** standard, **`>= 56 px`** when `touch.glovedMode` is `true`.
5. **Respect air-gap & security hygiene:**
   - Zero external URLs (`http://`, `https://`, `//host`) inside `profile`.
   - Zero unsafe CSS or script tokens (`@import`, `url(`, `expression(`, `javascript:`, `<script`, `</style`).
   - Any optional `manifestUrl` on the wrapper entry must use `https://`.
   - Include a clear open license identifier (e.g., `MIT`, `Apache-2.0`, `CC-BY-SA-4.0`, `GPL-3.0-only`).
6. **Verify locally before opening a PR:**
   ```bash
   python3 scripts/validate_and_build.py --check
   pytest -q tests/
   ```

## Moderation & Removal

Maintainers may remove or mark entries unreachable if:
- A referenced repository is deleted, hijacked, or fails validation.
- An entry introduces misleading safety labels, trackers, or policy violations.
- A creator opens a PR requesting removal of their own UI.
