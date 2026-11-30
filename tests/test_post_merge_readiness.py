from email.message import Message
import os
from pathlib import Path
import secrets
import subprocess
import sys

import pytest

from runtime_release import backend_release
from scripts import verify_post_merge as verifier

ROOT = Path(__file__).resolve().parents[1]
SHA = "ab" * 20
ORIGIN = "https://selected.example"


def login_response(path, commit=SHA):
    lang = path.split("=")[1]
    direction = {"en": "ltr", "ar": "rtl"}[lang]
    headers = Message()
    headers["Content-Type"] = "text/html; charset=utf-8"
    headers["X-Mizan-Commit"] = commit
    headers["X-Mizan-Commit-Source"] = "render_git_commit"
    body = (f'<html lang="{lang}" dir="{direction}"><form method="post" id="login-form">'
            '<input name="username"><input type="password" name="password"></form></html>')
    return 200, headers, body.encode()


def test_two_actual_gets_no_deploy(monkeypatch):
    calls = []
    monkeypatch.setenv("RENDER_STAGING_DEPLOY_HOOK_URL", "https://unused.invalid/hook")

    class Connection:
        def __init__(self, hostname, port, timeout):
            assert hostname == "selected.example"
            assert timeout > 0

        def request(self, method, path, headers):
            calls.append((method, path))
            self.status, self.headers, self.body = login_response(path)

        def getresponse(self):
            return self

        def read(self, limit):
            return self.body[:limit]

        def close(self):
            pass

    monkeypatch.setattr(verifier.http.client, "HTTPSConnection", Connection)
    result = verifier.verify(ORIGIN, SHA)
    assert result["status"] == "PASS"
    assert calls == [("GET", "/login?lang=en"), ("GET", "/login?lang=ar")]
    assert all(c["executed"] for c in result["required_checks"])


@pytest.mark.parametrize("mode", ["missing", "short", "untrusted", "mismatch", "second_worker"])
def test_requires_full_independent_identity_on_each_page(mode):
    def fetch(target, path):
        code, headers, body = login_response(path)
        if mode == "missing":
            del headers["X-Mizan-Commit"]
        elif mode == "short":
            headers.replace_header("X-Mizan-Commit", SHA[:12])
        elif mode == "untrusted":
            headers.replace_header("X-Mizan-Commit-Source", "asset_version")
        elif mode == "mismatch" or path.endswith("ar"):
            headers.replace_header("X-Mizan-Commit", "c" * 40)
        return code, headers, body + f'<script src="/static.js?v={SHA}"></script>'.encode()

    report = verifier.verify(ORIGIN, SHA, fetch)
    assert report["status"] == "BLOCKED_PREREQUISITE"
    first, second = report["required_checks"]
    if mode == "second_worker":
        assert first["status"] == "PASS" and second["observed_sha"] != report["expected_sha"]
    else:
        assert second["status"] == "NOT_RUN" and not second["executed"]
    if mode in ("short", "missing"):
        assert report["observed_shas"] == []


def test_no_required_checks_and_no_selected_target_cannot_pass(monkeypatch):
    assert verifier.verify(None, SHA)["status"] == "BLOCKED_PREREQUISITE"
    assert verifier.verify(ORIGIN, SHA[:7])["status"] == "BLOCKED_PREREQUISITE"
    monkeypatch.setattr(verifier, "REQUIRED", ())
    assert verifier.verify(ORIGIN, SHA)["status"] == "FAILED_TOOLING"


@pytest.mark.parametrize("fault,outcome", [
    ("wrong_form", "FAILED_APPLICATION"), ("http_500", "FAILED_APPLICATION"),
    ("redirect", "FAILED_APPLICATION"), ("network", "BLOCKED_PREREQUISITE"),
    ("decoder_error", "FAILED_TOOLING"),
])
def test_distinguishes_application_tooling_and_connectivity(fault, outcome):
    def fetch(target, path):
        if fault == "network":
            raise TimeoutError
        if fault == "decoder_error":
            raise RuntimeError("synthetic verifier failure")
        code, headers, body = login_response(path)
        if fault == "wrong_form":
            body = body.replace(b'login-form', b'register')
        return {"redirect": 302, "http_500": 500}.get(fault, code), headers, body

    result = verifier.verify(ORIGIN, SHA, fetch)
    assert result["status"] == outcome
    assert result["required_checks"][1]["status"] == "NOT_RUN"


def test_clean_source_dirty_source_and_provider_identity(tmp_path, monkeypatch):
    monkeypatch.delenv("RENDER", raising=False)
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()
    assert backend_release(tmp_path) == (None, None)
    git("init", "-q", "-b", "main")
    source = tmp_path / "source.py"
    source.write_text("pass\n", encoding="utf-8")
    git("add", "source.py")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
        "-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
    head = git("rev-parse", "HEAD")
    assert backend_release(tmp_path) == (head, "clean_git_checkout")
    source.write_text("modified\n", encoding="utf-8")
    assert backend_release(tmp_path) == (None, None)
    monkeypatch.setenv("RENDER", "true")
    monkeypatch.setenv("RENDER_GIT_COMMIT", head[:7])
    assert backend_release(tmp_path) == (None, None)
    monkeypatch.setenv("RENDER_GIT_COMMIT", SHA)
    assert backend_release(tmp_path) == (SHA, "render_git_commit")


def test_actual_app_import_requires_admin_and_allows_configured_startup(tmp_path):
    # Process-only private credentials. Disable local dotenv discovery and use
    # distinct SQLite files so neither case touches the developer's account data.
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "HOME",
                                       "USERPROFILE", "LOCALAPPDATA") if k in os.environ}
    env.update(PYTHON_DOTENV_DISABLED="1", SECRET_KEY=secrets.token_urlsafe(32),
               DATABASE_PATH=str(tmp_path / "missing.db"))
    def launch(code):
        return subprocess.run([sys.executable, "-B", "-X", "utf8", "-c", code], cwd=ROOT,
                              env=env, capture_output=True, timeout=90)
    missing = launch("import app")
    assert missing.returncode != 0 and b"ADMIN_PASSWORD environment variable is not set" in missing.stderr
    env.update(ADMIN_PASSWORD=secrets.token_urlsafe(32), DATABASE_PATH=str(tmp_path / "ready.db"))
    configured = launch("from app import app; r=app.test_client().get('/login'); "
                        "assert r.status_code == 200 and b'id=\"login-form\"' in r.data")
    assert configured.returncode == 0
