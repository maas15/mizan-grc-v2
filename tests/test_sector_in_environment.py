"""A finished strategy is not refused over how it words the user's sector."""
import os
import sys
import tempfile

import pytest

_TMP = tempfile.mkdtemp(prefix='sector_env_')
for _k, _v in {
        'DATABASE_URL': 'sqlite:///' + os.path.join(_TMP, 't.db'),
        'DATABASE_PATH': os.path.join(_TMP, 't.db'),
        'SECRET_KEY': 'k', 'ADMIN_PASSWORD': 'x', 'OPENAI_API_KEY': '',
        'REL2_SKIP_EXPORT_EVIDENCE': '1'}.items():
    os.environ.setdefault(_k, _v)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from release_engine_v3.org_facts import name_sector, sector_is_named  # noqa: E402

FORM = ['حكومي', 'بنوك/مالي', 'رعاية صحية', 'طاقة', 'اتصالات', 'تجزئة', 'تصنيع',
        'Government', 'Banking/Finance', 'Healthcare', 'Energy', 'Telecom',
        'Retail', 'Manufacturing']


def _defects(env, sector, lang='ar'):
    import app as A
    return [d[0] for d in A.validate_strategy_fail_closed(
        {'environment': env}, lang, diag_model={'sector': sector, 'frameworks': []})]


def test_usual_wording_is_accepted():
    env = '## 3. البيئة\n\nتخضع المنشآت في القطاع الصحي لإشراف تنظيمي.'
    assert sector_is_named(env, 'رعاية صحية')
    assert not sector_is_named(env, 'بنوك/مالي')
    assert 'environment_missing_sector_reference' not in _defects(env, 'رعاية صحية')
    assert 'environment_missing_sector_reference' in _defects(env, 'بنوك/مالي')


@pytest.mark.parametrize('sector', FORM)
def test_missing_sector_is_written(sector):
    lang = 'ar' if sector[0] > 'z' else 'en'
    head = '## 3. البيئة' if lang == 'ar' else '## 3. Environment'
    env = head + '\n\nنص.\n\n| أ | ب |\n|---|---|\n| 1 | 2 |'
    out = name_sector(env, sector, lang, 'الواحة')
    assert out.startswith(head) and out.endswith('| 1 | 2 |')
    assert sector_is_named(out, sector) and name_sector(out, sector, lang) == out
    assert 'environment_missing_sector_reference' not in _defects(out, sector, lang)
