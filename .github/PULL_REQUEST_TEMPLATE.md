## Custom UI Submission

- **UI ID:** `<slug>`
- **Creator Repo (`owner/repo`):** `<owner/repo>`
- **Tag / Version:** `v1.0.0`
- **License:** `<SPDX>`
- **Base Profile:** `hiking | offroad | ham | marine | tactical`

### Checklist

- [ ] Entry file is `entries/<id>.json` and filename matches `entry.id` and `profile.id`
- [ ] `python3 scripts/validate_and_build.py --check` passes locally
- [ ] `pytest -q tests/` passes locally
- [ ] Zero external URLs, trackers, or unsafe CSS/script tokens inside `profile`
- [ ] Contrast meets WCAG AA (`>= 4.5:1` text, `>= 3.0:1` accent)
- [ ] Touch targets meet `>= 44px` (`>= 56px` when `glovedMode: true`)
- [ ] Tested on device or simulator in both daylight and Red-Light OLED mode
