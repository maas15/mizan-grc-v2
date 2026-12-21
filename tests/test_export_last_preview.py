"""The owner can view the last PDF they exported, page by page."""
import os
import tempfile
import time

import pytest


@pytest.fixture()
def app_mod(monkeypatch, tmp_path):
    os.environ.setdefault('TESTING', '1')
    import app as app_mod
    # isolate the preview directory per test
    monkeypatch.setattr(tempfile, 'tempdir', str(tmp_path))
    monkeypatch.setenv('MIZAN_EXPORT_PREVIEW', '1')
    app_mod.app.config['TESTING'] = True
    return app_mod


def _pdf(path, pages=2):
    import pymupdf
    doc = pymupdf.open()
    for i in range(pages):
        page = doc.new_page()
        page.insert_text((72, 72), f'page {i + 1}')
    doc.save(str(path))
    doc.close()


def _login(client, user_id):
    with client.session_transaction() as sess:
        sess['user_id'] = user_id
        sess['username'] = f'user{user_id}'


def _store_for(app_mod, user_id, src):
    with app_mod.app.test_request_context('/'):
        from flask import session
        session['user_id'] = user_id
        app_mod._export_preview_store(str(src))


def test_owner_sees_info_and_page_image(app_mod, tmp_path):
    src = tmp_path / 'out.pdf'
    _pdf(src, pages=3)
    _store_for(app_mod, 7, src)
    client = app_mod.app.test_client()
    _login(client, 7)
    info = client.get('/api/export-last/info')
    assert info.status_code == 200
    assert info.get_json()['pages'] == 3
    page = client.get('/api/export-last/page/2?zoom=1')
    assert page.status_code == 200
    assert page.mimetype == 'image/png'
    assert page.data[:8] == b'\x89PNG\r\n\x1a\n'
    assert 'no-store' in page.headers.get('Cache-Control', '')


def test_another_user_cannot_see_it(app_mod, tmp_path):
    src = tmp_path / 'out.pdf'
    _pdf(src)
    _store_for(app_mod, 7, src)
    client = app_mod.app.test_client()
    _login(client, 8)
    assert client.get('/api/export-last/info').status_code == 404
    assert client.get('/api/export-last/page/1').status_code == 404


def test_anonymous_request_is_not_served(app_mod, tmp_path):
    src = tmp_path / 'out.pdf'
    _pdf(src)
    _store_for(app_mod, 7, src)
    client = app_mod.app.test_client()
    resp = client.get('/api/export-last/page/1')
    assert resp.status_code in (302, 401, 403)


def test_page_out_of_range(app_mod, tmp_path):
    src = tmp_path / 'out.pdf'
    _pdf(src, pages=2)
    _store_for(app_mod, 7, src)
    client = app_mod.app.test_client()
    _login(client, 7)
    assert client.get('/api/export-last/page/0').status_code == 404
    assert client.get('/api/export-last/page/3').status_code == 404


def test_copy_expires(app_mod, tmp_path):
    src = tmp_path / 'out.pdf'
    _pdf(src)
    _store_for(app_mod, 7, src)
    with app_mod.app.test_request_context('/'):
        from flask import session
        session['user_id'] = 7
        path = app_mod._export_preview_path(7)
    old = time.time() - app_mod._EXPORT_PREVIEW_TTL_SECONDS - 5
    os.utime(path, (old, old))
    client = app_mod.app.test_client()
    _login(client, 7)
    assert client.get('/api/export-last/info').status_code == 404
    assert not os.path.exists(path)


def test_off_by_default_outside_staging(app_mod, tmp_path, monkeypatch):
    for key in ('MIZAN_EXPORT_PREVIEW', 'RENDER_SERVICE_NAME',
                'RENDER_EXTERNAL_HOSTNAME'):
        monkeypatch.delenv(key, raising=False)
    assert app_mod._export_preview_enabled() is False
    src = tmp_path / 'out.pdf'
    _pdf(src)
    _store_for(app_mod, 7, src)
    assert not os.path.exists(app_mod._export_preview_path(7))
    client = app_mod.app.test_client()
    _login(client, 7)
    assert client.get('/api/export-last/info').status_code == 404
    assert client.get('/api/export-last/page/1').status_code == 404


def test_on_for_a_staging_render_service(app_mod, monkeypatch):
    monkeypatch.delenv('MIZAN_EXPORT_PREVIEW', raising=False)
    monkeypatch.setenv('RENDER_SERVICE_NAME', 'mizan-grc')
    monkeypatch.setenv(
        'RENDER_EXTERNAL_HOSTNAME', 'mizan-grc-rel21-staging.onrender.com')
    assert app_mod._export_preview_enabled() is True
    monkeypatch.setenv('RENDER_EXTERNAL_HOSTNAME', 'mizan-grc.onrender.com')
    assert app_mod._export_preview_enabled() is False


def test_explicit_flag_overrides_the_hostname(app_mod, monkeypatch):
    monkeypatch.setenv(
        'RENDER_EXTERNAL_HOSTNAME', 'mizan-grc-rel21-staging.onrender.com')
    monkeypatch.setenv('MIZAN_EXPORT_PREVIEW', '0')
    assert app_mod._export_preview_enabled() is False
