"""The text the page hands to the review, print, chat and TXT keeps its form.

It lost every line break and table bar on the way, so the quality review
reported broken tables and an empty initiative that the document did not have.
"""
import json
import pathlib
import shutil
import subprocess

import pytest

PAGE = (pathlib.Path(__file__).parents[1] / 'templates' / 'domain.html').read_text(
    encoding='utf-8')
TEXT = ('## 2. الركائز\n\n### الركيزة 1\n\n| # | المبادرة | المخرج |\n|---|---|---|\n'
        '| 1 | إعداد، ثم مراجعة | قرار |\n| 2 | DLP and data classification | — |\n\n'
        '- بند\n  - بند فرعي\n\nThe CSIRT runs awareness.')


def _clean(text):
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    start = PAGE.index('function _sanitizePreviewVisible')
    code = PAGE[start:PAGE.index('function _coercePreviewSection')]
    out = subprocess.run(
        [node, '-e', f'{code}\nprocess.stdout.write(JSON.stringify('
                     f'_sanitizePreviewVisible({json.dumps(text)})))'],
        capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_a_document_comes_out_as_it_went_in():
    assert _clean(TEXT) == TEXT


def test_internal_names_are_removed():
    assert _clean('| أ | ضبط family:soc_siem الوصول |\n| ب | governance_ciso دور |') == (
        '| أ | ضبط الوصول |\n| ب | دور |')


def test_the_page_names_its_domain_in_every_request():
    """It read a variable that no script defined, and sent an empty domain."""
    assert 'typeof domain_name' not in PAGE
    for call in ('/api/chat-document', '/api/review-policy', '/api/risk-appetite'):
        at = PAGE.index(f"fetch('{call}'")
        assert 'domain:currentDomain' in PAGE[at:at + 420], call


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_every_script_of_the_page_parses(lang, tmp_path):
    """One stray bracket stops the whole page, and no other test reads it."""
    import re
    import app
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    with app.app.test_client() as client:
        with app.app.app_context():
            db = app.get_db()
            db.execute("INSERT OR IGNORE INTO users (id, username, email, password_hash) "
                       "VALUES (9107, 'page_parse', 'page@parse', 'x')")
            db.commit()
        with client.session_transaction() as session:
            session.update(user_id=9107, username='page_parse', role='user', lang=lang)
        page = client.get(f'/domain/Global%20Standards?lang={lang}').get_data(as_text=True)
    scripts = re.findall(r'<script>(.*?)</script>', page, re.S)
    assert any('_onStrategyResult' in s for s in scripts)
    for number, script in enumerate(scripts):
        path = tmp_path / f'{number}.js'
        path.write_text(script, encoding='utf-8')
        out = subprocess.run([node, '--check', str(path)], capture_output=True, text=True)
        assert not out.returncode, out.stderr[:400]
