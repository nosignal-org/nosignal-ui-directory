#!/usr/bin/env python3
"""Zero-dependency validator & static directory builder for NoSignalMaps Custom UIs.

Validates every `entries/*.json` manifest against the strict declarative rules
enforced by the NoSignalMaps mobile companion (`nosignalmaps.ui-profile.v1` and
`openmapzim.ui-profile.v1`), including WCAG AA contrast, gloved touch target
floors, zero-external-URL air-gap scanning, and optional remote SHA-256 checks.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import socket
import sys
from typing import Any
from urllib.parse import urljoin, urlsplit
import urllib.request

ALLOWED_SCHEMAS = frozenset({"nosignalmaps.ui-profile.v1", "openmapzim.ui-profile.v1"})
DIRECTORY_SCHEMA = "nosignalmaps.ui-directory.v1"

VALID_THEMES = frozenset({"day", "dim-night", "red-light"})
VALID_MVUM = frozenset({"all", "4x4", "high_clearance", "moto", "open_now"})
VALID_LAND_MODES = frozenset({"topo_sun", "slope_grade", "elev_band", "lidar_mono"})
VALID_BASE_PROFILES = frozenset({"hiking", "offroad", "ham", "marine", "tactical"})
VALID_LAYER_KEYS = frozenset({"terrain", "trails", "imagery", "marine", "ham", "streetzim"})
REGISTERED_WIDGET_IDS = frozenset(
    {
        "inclinometer",
        "mvum_chips",
        "convoy_toggle",
        "rf_los_shortcut",
        "oled_red_light",
        "trail_card",
        "hazard_legend",
        "solar_shortcut",
        "cache_pill",
        "oled_battery_saver",
        "marine_depth_card",
        "vhf_ch16_shortcut",
        "compass_wmm25",
    }
)

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{1,47}$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+$")
HEX_COLOR_RE = re.compile(r"^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$")
EXTERNAL_URL_RE = re.compile(r"(?:https?://|(?<![a-z0-9:])//[a-z0-9.-]+)", re.IGNORECASE)
DANGEROUS_CSS_RE = re.compile(
    r"(@import|url\s*\(|expression\s*\(|javascript:|<script|</style)", re.IGNORECASE
)
MARINE_PRESET_RE = re.compile(r"^[a-z0-9_]{1,32}$")
TAG_RE = re.compile(r"^[a-z0-9-]{1,24}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REPO_REF_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:@[A-Za-z0-9._/-]+)?$")

MAX_REMOTE_MANIFEST_BYTES = 256 * 1024  # 256 KiB cap for remote declarative JSON
MAX_REMOTE_REDIRECTS = 3


def _assert_global_ip(raw_ip: str) -> None:
    ip = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if not ip.is_global:
        raise ValueError(f"remote manifestUrl resolves to non-public IP address ({ip})")


def validate_remote_manifest_url(url: str) -> str:
    """Enforce HTTPS-only public targets (blocks loopback, RFC1918, link-local, metadata IPs)."""
    parsed = urlsplit(url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"remote manifestUrl must use https:// (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise ValueError("remote manifestUrl must not contain embedded credentials")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("remote manifestUrl missing hostname")
    if host in ("localhost", "localhost.localdomain") or host.endswith(".local") or host.endswith(".internal"):
        raise ValueError(f"remote manifestUrl targets disallowed local hostname ({host})")

    # Direct IP literal check before DNS resolution
    try:
        _assert_global_ip(host)
        return url
    except ValueError as exc:
        if "non-public IP" in str(exc):
            raise

    port = parsed.port or 443
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {host}: {exc}") from exc
    if not infos:
        raise ValueError(f"DNS returned no addresses for {host}")
    for info in infos:
        sockaddr = info[4]
        if sockaddr:
            _assert_global_ip(str(sockaddr[0]))
    return url


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Enforce redirect hop cap and re-validate every redirect target against SSRF rules."""

    def __init__(self, max_redirects: int = MAX_REMOTE_REDIRECTS) -> None:
        super().__init__()
        self._max_redirects = max_redirects
        self._hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        self._hops += 1
        if self._hops > self._max_redirects:
            raise ValueError(f"remote manifestUrl exceeded {self._max_redirects} redirects")
        resolved_target = urljoin(req.full_url, newurl)
        validate_remote_manifest_url(resolved_target)
        return super().redirect_request(req, fp, code, msg, headers, resolved_target)


def fetch_remote_manifest_bytes(
    manifest_url: str,
    *,
    timeout: int = 15,
    max_bytes: int = MAX_REMOTE_MANIFEST_BYTES,
) -> bytes:
    """Safely fetch a remote UI manifest over HTTPS with SSRF, redirect, and size guards."""
    validate_remote_manifest_url(manifest_url)
    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler())
    req = urllib.request.Request(manifest_url, headers={"Accept": "application/json"})
    with opener.open(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        if final_url and final_url != manifest_url:
            validate_remote_manifest_url(final_url)
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"remote manifest exceeds {max_bytes} byte cap")
    return data


def _parse_hex_rgb(hex_color: str) -> tuple[int, int, int] | None:
    clean = hex_color.strip().lstrip("#")
    if len(clean) == 3:
        return (int(clean[0] * 2, 16), int(clean[1] * 2, 16), int(clean[2] * 2, 16))
    if len(clean) in (6, 8):
        return (int(clean[0:2], 16), int(clean[2:4], 16), int(clean[4:6], 16))
    return None


def _relative_luminance(rgb: tuple[int, int, int]) -> float:
    ch = []
    for c in rgb:
        s = c / 255.0
        ch.append(s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4)
    return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2]


def compute_contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    fg = _parse_hex_rgb(fg_hex)
    bg = _parse_hex_rgb(bg_hex)
    if fg is None or bg is None:
        return 0.0
    l1 = _relative_luminance(fg)
    l2 = _relative_luminance(bg)
    hi, lo = max(l1, l2), min(l1, l2)
    return (hi + 0.05) / (lo + 0.05)


def _scan_strings_forbidden(value: Any, path: str, errors: list[str]) -> None:
    if isinstance(value, str):
        if EXTERNAL_URL_RE.search(value):
            errors.append(f"{path}: external URLs are forbidden in air-gapped UI profiles")
        if DANGEROUS_CSS_RE.search(value):
            errors.append(f"{path}: unsafe CSS or script token rejected")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _scan_strings_forbidden(item, f"{path}[{idx}]", errors)
    elif isinstance(value, dict):
        for key, item in value.items():
            _scan_strings_forbidden(item, f"{path}.{key}", errors)


def _check_hex(obj: dict[str, Any], key: str, path: str, errors: list[str]) -> str:
    val = obj.get(key)
    if not isinstance(val, str) or not HEX_COLOR_RE.match(val):
        errors.append(f"{path}.{key}: expected hex color (#RGB, #RRGGBB, or #RRGGBBAA)")
        return "#000000"
    return val


def validate_ui_profile(raw: Any) -> list[str]:
    """Validate a declarative UI profile dict, returning a list of error strings."""
    errors: list[str] = []
    if not isinstance(raw, dict):
        return ["profile root must be a JSON object"]

    _scan_strings_forbidden(raw, "profile", errors)

    if raw.get("schema") not in ALLOWED_SCHEMAS:
        errors.append(
            'schema: must equal "nosignalmaps.ui-profile.v1" or "openmapzim.ui-profile.v1"'
        )

    pid = raw.get("id")
    if not isinstance(pid, str) or not SLUG_RE.match(pid):
        errors.append("id: must match ^[a-z0-9][a-z0-9_-]{1,47}$")

    name = raw.get("name")
    if not isinstance(name, str) or not name.strip() or len(name) > 64:
        errors.append("name: must be a non-empty string up to 64 characters")

    version = raw.get("version")
    if not isinstance(version, str) or not SEMVER_RE.match(version):
        errors.append("version: must match semver X.Y.Z")

    desc = raw.get("description")
    if desc is not None and (not isinstance(desc, str) or len(desc) > 240):
        errors.append("description: must be a string up to 240 characters")

    author = raw.get("author")
    if author is not None and (not isinstance(author, str) or len(author) > 64):
        errors.append("author: must be a string up to 64 characters")

    base_profile = raw.get("baseProfile")
    if base_profile is not None and base_profile not in VALID_BASE_PROFILES:
        errors.append(
            'baseProfile: must be one of "hiking", "offroad", "ham", "marine", or "tactical"'
        )

    layers = raw.get("layers")
    if layers is not None:
        if not isinstance(layers, dict):
            errors.append("layers: must be an object mapping layer keys to booleans")
        else:
            for k, v in layers.items():
                if k not in VALID_LAYER_KEYS:
                    errors.append(f"layers.{k}: unknown layer key")
                elif not isinstance(v, bool):
                    errors.append(f"layers.{k}: must be boolean")

    marine_preset = raw.get("marinePreset")
    if marine_preset is not None and (
        not isinstance(marine_preset, str) or not MARINE_PRESET_RE.match(marine_preset)
    ):
        errors.append("marinePreset: must match ^[a-z0-9_]{1,32}$")

    tags = raw.get("tags")
    if tags is not None:
        if not isinstance(tags, list) or len(tags) > 6:
            errors.append("tags: must be an array of up to 6 tag strings")
        else:
            for t in tags:
                if not isinstance(t, str) or not TAG_RE.match(t):
                    errors.append(f'tags: invalid tag "{t}" (expected ^[a-z0-9-]{{1,24}}$)')

    display = raw.get("display")
    if not isinstance(display, dict):
        errors.append("display: required object missing")
    else:
        if display.get("defaultTheme") not in VALID_THEMES:
            errors.append('display.defaultTheme: must be "day", "dim-night", or "red-light"')
        for bkey in ("oledMode", "batterySaver", "disableBackdropBlur"):
            if not isinstance(display.get(bkey), bool):
                errors.append(f"display.{bkey}: must be boolean")

    touch = raw.get("touch")
    if not isinstance(touch, dict):
        errors.append("touch: required object missing")
    else:
        gloved = touch.get("glovedMode")
        if not isinstance(gloved, bool):
            errors.append("touch.glovedMode: must be boolean")
        mt = touch.get("minTargetPx")
        if (
            isinstance(mt, bool)
            or not isinstance(mt, (int, float))
            or not math.isfinite(mt)
            or mt < 44
            or mt > 96
        ):
            errors.append("touch.minTargetPx: must be a number between 44 and 96")
        elif gloved is True and mt < 56:
            errors.append("touch.minTargetPx: must be >= 56 when glovedMode is true")

    tokens = raw.get("tokens")
    if not isinstance(tokens, dict):
        errors.append("tokens: required object missing")
    else:
        accent = _check_hex(tokens, "accent", "tokens", errors)
        _check_hex(tokens, "accentContrast", "tokens", errors)
        bg_panel = _check_hex(tokens, "bgPanel", "tokens", errors)
        _check_hex(tokens, "bgElevated", "tokens", errors)
        _check_hex(tokens, "border", "tokens", errors)
        text_primary = _check_hex(tokens, "textPrimary", "tokens", errors)
        _check_hex(tokens, "textMuted", "tokens", errors)

        radius = tokens.get("radiusPx")
        if (
            isinstance(radius, bool)
            or not isinstance(radius, (int, float))
            or not math.isfinite(radius)
            or radius < 0
            or radius > 24
        ):
            errors.append("tokens.radiusPx: must be a number between 0 and 24")

        scale = tokens.get("fontScale")
        if (
            isinstance(scale, bool)
            or not isinstance(scale, (int, float))
            or not math.isfinite(scale)
            or scale < 0.85
            or scale > 1.35
        ):
            errors.append("tokens.fontScale: must be a number between 0.85 and 1.35")

        if HEX_COLOR_RE.match(text_primary) and HEX_COLOR_RE.match(bg_panel):
            tr = compute_contrast_ratio(text_primary, bg_panel)
            if tr < 4.5:
                errors.append(
                    f"tokens contrast: textPrimary vs bgPanel is {tr:.2f}:1 (WCAG AA requires >= 4.5:1)"
                )
        if HEX_COLOR_RE.match(accent) and HEX_COLOR_RE.match(bg_panel):
            ar = compute_contrast_ratio(accent, bg_panel)
            if ar < 3.0:
                errors.append(
                    f"tokens contrast: accent vs bgPanel is {ar:.2f}:1 (UI requires >= 3.0:1)"
                )

    palettes = raw.get("palettes")
    if palettes is not None:
        if not isinstance(palettes, dict):
            errors.append("palettes: must be an object")
        else:
            td = palettes.get("trailDifficulty")
            if td is not None:
                if not isinstance(td, dict):
                    errors.append("palettes.trailDifficulty: must be an object")
                else:
                    for k in ("easy", "moderate", "hard", "extreme"):
                        _check_hex(td, k, "palettes.trailDifficulty", errors)
            sh = palettes.get("slopeHazard")
            if sh is not None:
                if not isinstance(sh, dict):
                    errors.append("palettes.slopeHazard: must be an object")
                else:
                    for k in ("low", "moderate", "elevated", "high", "extreme"):
                        _check_hex(sh, k, "palettes.slopeHazard", errors)

    widgets = raw.get("widgets")
    if not isinstance(widgets, list):
        errors.append("widgets: required array missing")
    else:
        for w in widgets:
            if not isinstance(w, str) or w not in REGISTERED_WIDGET_IDS:
                errors.append(f'widgets: unknown widget id "{w}"')

    defaults = raw.get("defaults")
    if defaults is not None:
        if not isinstance(defaults, dict):
            errors.append("defaults: must be an object")
        else:
            lm = defaults.get("landMode")
            if lm is not None and lm not in VALID_LAND_MODES:
                errors.append("defaults.landMode: invalid land mode")
            mf = defaults.get("mvumFilter")
            if mf is not None and mf not in VALID_MVUM:
                errors.append("defaults.mvumFilter: invalid MVUM filter")

    return errors


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def validate_and_compile_entries(
    entries_dir: Path,
    seq: int = 1,
    verify_remote: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    errors: list[str] = []
    compiled_entries: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    if not entries_dir.is_dir():
        return {}, [f"Entries directory not found: {entries_dir}"]

    json_files = sorted(p for p in entries_dir.iterdir() if p.is_file() and p.suffix == ".json")
    if not json_files:
        return {}, [f"No entry JSON files found in {entries_dir}"]

    for path in json_files:
        label = path.name
        try:
            raw_entry = json.loads(path.read_text(encoding="utf-8"))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{label}: invalid JSON ({exc})")
            continue

        if not isinstance(raw_entry, dict):
            errors.append(f"{label}: entry root must be a JSON object")
            continue

        entry_id = raw_entry.get("id")
        if not isinstance(entry_id, str) or not SLUG_RE.match(entry_id):
            errors.append(f"{label}: id must match ^[a-z0-9][a-z0-9_-]{{1,47}}$")
            continue
        if path.stem != entry_id:
            errors.append(f'{label}: filename stem "{path.stem}" must match entry.id "{entry_id}"')
        if entry_id in seen_ids:
            errors.append(f'{label}: duplicate entry id "{entry_id}"')
            continue
        seen_ids.add(entry_id)

        tier = raw_entry.get("tier", 1)
        if tier != 1:
            errors.append(f"{label}: only tier 1 declarative JSON entries are supported currently")

        repo_ref = raw_entry.get("repoRef")
        if repo_ref is not None and (not isinstance(repo_ref, str) or not REPO_REF_RE.match(repo_ref)):
            errors.append(f'{label}: invalid repoRef "{repo_ref}" (expected owner/repo[@ref])')

        manifest_url = raw_entry.get("manifestUrl")
        if manifest_url is not None:
            if not isinstance(manifest_url, str) or not manifest_url.startswith("https://"):
                errors.append(f"{label}: manifestUrl must use https://")

        declared_sha = raw_entry.get("sha256")
        if declared_sha is not None and (
            not isinstance(declared_sha, str) or not SHA256_RE.match(declared_sha)
        ):
            errors.append(f"{label}: sha256 must be 64 lowercase hex characters")

        profile = raw_entry.get("profile")
        prof_errors = validate_ui_profile(profile)
        for pe in prof_errors:
            errors.append(f"{label}: {pe}")
        if prof_errors or not isinstance(profile, dict):
            continue

        if profile.get("id") != entry_id:
            errors.append(
                f'{label}: profile.id "{profile.get("id")}" must match entry.id "{entry_id}"'
            )

        computed_sha = hashlib.sha256(canonical_json_bytes(profile)).hexdigest()
        if declared_sha is not None and declared_sha != computed_sha:
            errors.append(
                f"{label}: declared sha256 {declared_sha} does not match canonical profile hash {computed_sha}"
            )

        if verify_remote and isinstance(manifest_url, str) and manifest_url.startswith("https://"):
            try:
                remote_bytes = fetch_remote_manifest_bytes(manifest_url, timeout=15)
                remote_sha = hashlib.sha256(
                    canonical_json_bytes(json.loads(remote_bytes.decode("utf-8")))
                ).hexdigest()
                if remote_sha != computed_sha:
                    errors.append(
                        f"{label}: remote manifestUrl hash mismatch ({remote_sha} != {computed_sha})"
                    )
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{label}: remote verification failed for {manifest_url} ({exc})")

        compiled_item: dict[str, Any] = {
            "id": entry_id,
            "name": profile["name"],
            "version": profile["version"],
            "author": profile.get("author", "Community"),
            "description": profile.get("description", ""),
            "tags": profile.get("tags", []),
            "tier": tier,
            "license": raw_entry.get("license", "MIT"),
            "sha256": computed_sha,
            "profile": profile,
        }
        if repo_ref:
            compiled_item["repoRef"] = repo_ref
        if manifest_url:
            compiled_item["manifestUrl"] = manifest_url
        compiled_entries.append(compiled_item)

    doc = {
        "schema": DIRECTORY_SCHEMA,
        "directorySeq": seq,
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "entries": compiled_entries,
    }
    return doc, errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate & build NoSignalMaps UI Directory.")
    parser.add_argument(
        "--entries-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "entries",
        help="Directory containing <id>.json entry files",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "dist" / "v1" / "directory.json",
        help="Output path for compiled directory.json",
    )
    parser.add_argument("--seq", type=int, default=1, help="Monotonic directory sequence number")
    parser.add_argument("--check", action="store_true", help="Validate only; do not write output")
    parser.add_argument(
        "--verify-remote",
        action="store_true",
        help="Fetch each entry manifestUrl and verify SHA-256 matches local profile",
    )
    args = parser.parse_args(argv)

    doc, errors = validate_and_compile_entries(
        args.entries_dir,
        seq=args.seq,
        verify_remote=args.verify_remote,
    )
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        print(f"Validation FAILED with {len(errors)} error(s).", file=sys.stderr)
        return 1

    print(f"Validated {len(doc['entries'])} UI directory entr(y/ies) with 0 errors.")
    if not args.check:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote {args.output} ({args.output.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
