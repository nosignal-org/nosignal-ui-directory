"""Tests for NoSignalMaps UI Directory validator, compiler & Ed25519 signer."""

from __future__ import annotations

import copy
import json
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))

import validate_and_build as vb  # noqa: E402

SAMPLE_PROFILE = json.loads((ROOT / "entries" / "sar-incident-command.json").read_text())["profile"]


def test_starter_entries_pass_validation_and_build(tmp_path: Path) -> None:
    out_file = tmp_path / "v1" / "directory.json"
    doc, errors = vb.validate_and_compile_entries(ROOT / "entries", seq=7)
    assert errors == []
    assert doc["schema"] == "nosignalmaps.ui-directory.v1"
    assert doc["directorySeq"] == 7
    assert len(doc["entries"]) == 5
    ids = {e["id"] for e in doc["entries"]}
    assert ids == {
        "sar-incident-command",
        "bluewater-offshore",
        "backcountry-ski-avy",
        "overland-night-convoy",
        "bush-pilot-vfr",
    }
    rc = vb.main(["--entries-dir", str(ROOT / "entries"), "--output", str(out_file), "--seq", "7"])
    assert rc == 0
    assert out_file.is_file()


def test_rejects_bad_schema_and_unknown_widget() -> None:
    bad_schema = copy.deepcopy(SAMPLE_PROFILE)
    bad_schema["schema"] = "openmapzim.ui-profile.v99"
    assert any("schema:" in e for e in vb.validate_ui_profile(bad_schema))

    bad_widget = copy.deepcopy(SAMPLE_PROFILE)
    bad_widget["widgets"].append("evil_arbitrary_iframe")
    assert any("unknown widget id" in e for e in vb.validate_ui_profile(bad_widget))


def test_rejects_external_urls_and_script_injection() -> None:
    ext = copy.deepcopy(SAMPLE_PROFILE)
    ext["description"] = "Pulls remote assets from https://tracker.example/beacon"
    assert any("external URLs" in e for e in vb.validate_ui_profile(ext))

    inj = copy.deepcopy(SAMPLE_PROFILE)
    inj["description"] = "Try javascript:alert(1) or @import url(x)"
    errs = vb.validate_ui_profile(inj)
    assert any("unsafe CSS or script token" in e for e in errs)


def test_rejects_low_wcag_contrast_and_undersized_gloved_targets() -> None:
    low_contrast = copy.deepcopy(SAMPLE_PROFILE)
    low_contrast["tokens"]["bgPanel"] = "#101010"
    low_contrast["tokens"]["textPrimary"] = "#1c1c1c"
    assert any("WCAG AA" in e for e in vb.validate_ui_profile(low_contrast))

    tiny_glove = copy.deepcopy(SAMPLE_PROFILE)
    tiny_glove["touch"]["glovedMode"] = True
    tiny_glove["touch"]["minTargetPx"] = 48
    assert any(">= 56" in e for e in vb.validate_ui_profile(tiny_glove))


def test_rejects_filename_id_mismatch(tmp_path: Path) -> None:
    entries = tmp_path / "entries"
    entries.mkdir()
    entry = {"id": "valid-id", "tier": 1, "license": "MIT", "profile": copy.deepcopy(SAMPLE_PROFILE)}
    entry["profile"]["id"] = "valid-id"
    (entries / "wrong-name.json").write_text(json.dumps(entry))
    _, errors = vb.validate_and_compile_entries(entries)
    assert any("filename stem" in e for e in errors)


def test_ed25519_keygen_sign_verify_and_tamper_detection(tmp_path: Path) -> None:
    signer = SCRIPTS / "sign_directory.mjs"
    priv = tmp_path / "priv.pem"
    pub = tmp_path / "pub.hex"
    unsigned = tmp_path / "directory.json"
    signed = tmp_path / "directory.signed.json"

    assert vb.main(["--entries-dir", str(ROOT / "entries"), "--output", str(unsigned), "--seq", "1"]) == 0

    subprocess.run(
        ["node", str(signer), "keygen", "--out-priv", str(priv), "--out-pub", str(pub)],
        check=True,
    )
    pubkey_hex = pub.read_text().strip()
    assert len(pubkey_hex) == 64

    subprocess.run(
        ["node", str(signer), "sign", "--in", str(unsigned), "--out", str(signed), "--key-file", str(priv)],
        check=True,
    )
    subprocess.run(
        ["node", str(signer), "verify", "--in", str(signed), "--pubkey", pubkey_hex],
        check=True,
    )

    tampered = json.loads(signed.read_text())
    tampered["entries"][0]["name"] = "TAMPERED NAME"
    tampered_path = tmp_path / "tampered.json"
    tampered_path.write_text(json.dumps(tampered))

    bad_proc = subprocess.run(
        ["node", str(signer), "verify", "--in", str(tampered_path), "--pubkey", pubkey_hex],
        capture_output=True,
        text=True,
    )
    assert bad_proc.returncode != 0
    assert "FAILED" in bad_proc.stderr


def test_remote_manifest_ssrf_and_size_guards(monkeypatch) -> None:
    import io
    import pytest

    for bad_url in (
        "http://example.com/nosignal-ui.json",
        "file:///etc/passwd",
        "https://127.0.0.1/nosignal-ui.json",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.1/internal.json",
        "https://[::1]/internal.json",
        "https://localhost/internal.json",
        "https://user:pass@example.com/ui.json",
    ):
        with pytest.raises(ValueError):
            vb.validate_remote_manifest_url(bad_url)

    # DNS resolving to private IP must be rejected
    monkeypatch.setattr(
        vb.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(vb.socket.AF_INET, vb.socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))],
    )
    with pytest.raises(ValueError, match="non-public IP"):
        vb.validate_remote_manifest_url("https://rebind.example/nosignal-ui.json")

    # Redirect handler must reject redirects to private/metadata IPs
    handler = vb._SafeHttpsRedirectHandler()
    req = vb.urllib.request.Request("https://public.example/nosignal-ui.json")
    with pytest.raises(ValueError, match="non-public IP"):
        handler.redirect_request(req, None, 302, "Found", {}, "https://169.254.169.254/secret")

    # Oversized remote manifest (> max_bytes) must fail closed
    monkeypatch.setattr(
        vb.socket,
        "getaddrinfo",
        lambda host, port, type=0: [(vb.socket.AF_INET, vb.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
    )

    class _FakeResp(io.BytesIO):
        def geturl(self) -> str:
            return "https://public.example/nosignal-ui.json"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    class _FakeOpener:
        def open(self, req, timeout=15):
            return _FakeResp(b"x" * 2048)

    monkeypatch.setattr(vb.urllib.request, "build_opener", lambda *a, **k: _FakeOpener())
    with pytest.raises(ValueError, match="byte cap"):
        vb.fetch_remote_manifest_bytes("https://public.example/nosignal-ui.json", max_bytes=1024)


def test_publish_workflow_fails_closed_without_signing_key() -> None:
    wf = (ROOT / ".github" / "workflows" / "publish-directory.yml").read_text(encoding="utf-8")
    assert "publishing unsigned directory.json" not in wf
    assert "exit 1" in wf
    assert "if: ${{ env.R2_BUCKET" not in wf

