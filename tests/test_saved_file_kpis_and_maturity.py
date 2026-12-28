"""Files of saved strategies: own indicators, and one maturity path."""
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('TESTING', '1')
os.environ.setdefault('SECRET_KEY', 'x' * 40)
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault(
    'DATABASE_PATH', os.path.join(tempfile.mkdtemp(), 'test.db'))

from release_engine_v3 import maturity_path as mp  # noqa: E402
from release_engine_v3 import rel32_compiler as comp  # noqa: E402
from release_engine_v3.rel32_frozen_artifact_persist import (  # noqa: E402
    REL32_FROZEN_DB_KEY,
)
from release_engine_v3.saved_kpis import with_own_kpis  # noqa: E402

OWN = 'معدل نجاح اختبارات استعادة نظام الملف الصحي الإلكتروني'
CONTENT = (
    '## 1. الرؤية\n\nنص\n\n## 6. مؤشرات الأداء\n\n'
    '| # | وصف المؤشر | القيمة المستهدفة | صيغة الاحتساب | مصدر البيانات | '
    'تواتر القياس |\n|---|---|---|---|---|---|\n\n'
    f'| 1 | {OWN} | ≥ 99% | عمليات الاستعادة الناجحة / إجمالي العمليات × 100 '
    '| منصة النسخ الاحتياطي | شهري |\n\n## 7. تقييم الثقة\n\nنص\n')
VISION = ('خلال ثلاث سنوات، تنتقل المستشفى من مستوى النضج الأولي إلى مستوى '
          'النضج المُدار، مع قدرة استجابة موثقة.')
CONF = ('درجة الثقة: 75%\n\n### مسار النضج المؤسسي\n\n'
        'مستوى النضج الحالي: ابتدائي (initial)\n'
        'مستوى النضج المستهدف: تطويري خلال 18 شهراً\n\nيعكس هذا المسار.\n')


def _record():
    kpis, _, _ = comp._build_kpis_section(
        '', lang='ar', backend={'domain': 'cyber'}, domain='cyber')
    return ({REL32_FROZEN_DB_KEY: {'artifact': {
        'selected_frameworks': ['NCA ECC'],
        'legacy_sections': {'kpis': kpis, 'gaps': 'g'},
        'canonical_sections': {'kpi_kri': {'title': 't', 'table_rows': []}},
    }}}, {'kpis': kpis, 'vision': 'v'})


def test_frozen_catalogue_gives_way_to_the_documents_indicators():
    cj, secs = _record()
    before = cj[REL32_FROZEN_DB_KEY]['artifact']['legacy_sections']['kpis']
    new_cj, new_secs = with_own_kpis(cj, secs, CONTENT)
    art = new_cj[REL32_FROZEN_DB_KEY]['artifact']
    assert OWN in art['legacy_sections']['kpis'] and OWN in new_secs['kpis']
    assert OWN in [r[1] for r in
                   art['canonical_sections']['kpi_kri']['table_rows']]
    assert art['legacy_sections']['gaps'] == 'g' and new_secs['vision'] == 'v'
    # the loaded record itself is not modified
    assert cj[REL32_FROZEN_DB_KEY]['artifact']['legacy_sections'][
        'kpis'] == before
    # nothing left to do the second time
    again, _ = with_own_kpis(new_cj, new_secs, CONTENT)
    assert again is new_cj


def test_the_copys_hash_describes_what_it_now_contains():
    # the export lock compares the second file (PDF after Word) with it
    from release_engine_v3.rel32_frozen_artifact_persist import (
        final_document_artifact_from_dict,
    )
    from release_engine_v3.render_tree import build_render_tree
    cj, secs = _record()
    blob = cj[REL32_FROZEN_DB_KEY]
    blob['artifact'].update(render_tree_hash='old', canonical_hash='c')
    blob.update(rel3_render_tree_hash='old', rel3_canonical_hash='c')
    new = with_own_kpis(cj, secs, CONTENT)[0][REL32_FROZEN_DB_KEY]
    art = new['artifact']
    tree = build_render_tree(
        final_document_artifact_from_dict(art)).render_tree_hash
    assert tree and tree != 'old'
    assert art['render_tree_hash'] == new['rel3_render_tree_hash'] == tree
    assert art['export_manifest']['render_tree_hash'] == tree
    assert new['route_equivalence']['generation']['render_tree_hash'] == tree
    assert art['canonical_hash'] == new['rel3_canonical_hash'] == 'c'
    assert blob['rel3_render_tree_hash'] == 'old'


def test_record_without_a_table_or_frozen_copy_is_left_alone():
    cj, secs = _record()
    assert with_own_kpis(cj, secs, 'بلا جدول') == (cj, secs)
    assert with_own_kpis({}, secs, CONTENT) == ({}, secs)


def test_target_names_both_steps():
    out = mp.with_vision_target(CONF, VISION)
    assert ('مستوى النضج المستهدف: تطويري خلال 18 شهراً، ثم مُدار خلال ثلاث '
            'سنوات وفق الرؤية\n') in out
    assert mp.with_vision_target(out, VISION) == out
    assert mp.document_with_vision_target(VISION + '\n\n' + CONF) == \
        VISION + '\n\n' + out


def test_target_is_unchanged_when_the_vision_adds_nothing():
    for vision in ('', 'رؤية بلا مستوى.',
                   'تنتقل الجهة إلى مستوى النضج التطويري.',
                   'رؤية.\n| إلى مستوى النضج المُدار |'):
        assert mp.with_vision_target(CONF, vision) == CONF


def test_sentence_for_the_files():
    assert mp.maturity_sentence(CONF, VISION) == (
        'مستوى النضج الحالي: ابتدائي. مستوى النضج المستهدف: تطويري خلال 18 '
        'شهراً، ثم مُدار خلال ثلاث سنوات وفق الرؤية.')
    assert mp.maturity_sentence('درجة الثقة: 75%') == ''
    en = ('Current maturity level: Initial (initial)\n'
          'Target maturity level: Developing within 18 months\n')
    assert mp.maturity_sentence(
        en, 'Within three years we move to a managed maturity.') == (
        'Current maturity level: Initial. Target maturity level: Developing '
        'within 18 months, then Managed Within three years as the vision '
        'states.').replace('Within three', 'within three')
