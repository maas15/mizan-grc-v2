"""Only complete evidence may replace compiler-generated confidence data."""
from copy import deepcopy

import pytest

from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument, ConfidenceFactorRow
from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
from tests.test_pr146_arabic_source_preservation import _structural_confidence_fixture


@pytest.mark.parametrize('weighted', [False, True])
def test_owned_confidence_preserves_all_source_and_replaces_compiler_defaults(weighted):
    text = _structural_confidence_fixture().replace(
        '| # | المخاطر |', '| م | وصف المخاطر |').replace('| 3 | خطر الخدمة', '| R-03 | خطر الخدمة')
    text = text.replace('مالك الخدمة 3 |', 'مالك  الخدمة 3 |')
    if weighted:
        text += ('\n\n| العامل | الوزن | الدرجة | المساهمة |\n|---|---|---|---|\n'
                 '| حدود التفويض | 25% | 4 | 20% |')
    doc = CanonicalStrategyDocument(
        confidence_score='11%', confidence_rationale='catalog rationale',
        confidence_factors=(ConfidenceFactorRow('catalog', '25%', '4', '20%'),))
    assert bind_provider_confidence(text, 'ar', doc) == text
    assert doc.confidence_score == '78%'
    assert 'فجوات التشغيل المعتمدة' in doc.confidence_rationale
    assert '###' not in doc.confidence_rationale
    assert len(doc.risk_register) == 6 and doc.risk_register[2].number == 'R-03'
    assert doc.risk_register[2].owner == 'مالك  الخدمة 3'
    assert len(doc.metadata['provider_critical_success_factors']) == 5
    assert doc.metadata['provider_critical_success_factors'][0]['importance'] == 'عالٍ'
    assert doc.confidence_factors == (
        (ConfidenceFactorRow('حدود التفويض', '25%', '4', '20%'),) if weighted else ())


@pytest.mark.parametrize('mutation', ['partial', 'ownerless', 'no-score', 'ambiguous-score',
                                      'no-rationale', 'no-trajectory', 'weak-risk', 'other-lang'])
def test_incomplete_confidence_cannot_mutate_compiled_document(mutation):
    text = _structural_confidence_fixture(owner=mutation != 'ownerless', trajectory=mutation != 'no-trajectory')
    if mutation == 'partial':
        text = '\n'.join(line for line in text.splitlines() if not line.startswith('| 5 | عامل'))
    elif mutation == 'no-score':
        text = text.replace('**درجة الثقة:** 78%', 'هناك نسبة 78% في عنصر آخر')
    elif mutation == 'ambiguous-score':
        text += '\nدرجة الثقة: 99%'
    elif mutation == 'no-rationale':
        start, end = text.index('### مبررات التقييم'), text.index('### عوامل النجاح')
        text = text[:start] + text[end:]
    elif mutation == 'weak-risk':
        text = text.replace('اختبار استعادة الخدمة 1 وفق NCA DCC مع توثيق أدلة النسخ الاحتياطي واعتماد مالك الخدمة ضمن خطة التعافي', 'إجراء')
    doc = CanonicalStrategyDocument(confidence_score='40%', metadata={'original': True})
    before = deepcopy(doc)
    assert bind_provider_confidence(text, 'en' if mutation == 'other-lang' else 'ar', doc) is None
    assert doc == before
