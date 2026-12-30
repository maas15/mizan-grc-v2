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
