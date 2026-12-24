"""The PDF builder assumes NCA ECC / NCA DCC only for cyber.

A saved AI strategy without stored frameworks was built with the cyber
defaults: the PDF named NCA ECC / NCA DCC instead of SDAIA (staging #31) or
was refused because the longer name overflowed a roadmap cell (staging #24).
"""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

import pytest
from flask.testing import FlaskClient

import app

NCA = ['NCA ECC', 'NCA DCC']


def _posted_frameworks(monkeypatch, domain, lang, selected=None):
    sent = {}

    class _Resp:
        status_code = 200
        data = b'%PDF-stub'

    def _post(self, path, *args, **kwargs):
        sent['path'] = path
        sent.update(kwargs.get('json') or {})
        return _Resp()

    monkeypatch.setattr(FlaskClient, 'post', _post)
    build = app._rel2_backend_callables()['build_pdf_bytes']
    assert build('content', lang, domain=domain,
                 selected_frameworks=selected) == _Resp.data
    assert sent['path'] == '/api/generate-pdf'
    return sent['selected_frameworks']


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('domain', ['ai', 'data', 'dt', 'erm', 'global'])
def test_other_domains_get_no_nca_default(monkeypatch, domain, lang):
    assert _posted_frameworks(monkeypatch, domain, lang) == []


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_cyber_keeps_its_default(monkeypatch, lang):
    assert _posted_frameworks(monkeypatch, 'cyber', lang) == NCA


def test_explicit_selection_is_passed_through(monkeypatch):
    got = _posted_frameworks(monkeypatch, 'ai', 'ar', ['SDAIA'])
    assert got and all('SDAIA' in f for f in got)
