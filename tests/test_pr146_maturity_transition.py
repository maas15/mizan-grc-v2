"""Source-preserving repair of explicitly labelled Arabic maturity levels."""
from decimal import Decimal

import pytest

from release_engine_v3.pr146_maturity import projection_facts
from tests.test_pr146_arabic_source_preservation import (
    _contract_context, _run_structural_repair, _structural_confidence_fixture, structural_application,
)


_CONDITION = (' خلال ١٨ شهراً بشرط اجتياز اختبار استعادة الخدمة وتوثيق '
              'نتائجه في سجل المراجعة المعتمد.')


@pytest.mark.parametrize('target,origin', [
    ('**مستوى النضج المستهدف:** الانتقال من المستوى الثاني إلى المستوى الثالث', {Decimal(2)}),
    ('**مستوى النضج المستهدف:** الانتقال من المستوى ٢ إلى ٣', {Decimal(2)}),
    ('**مستوى النضج المستهدف:** المستوى (٣)', set()),
    ('**مستوى النضج المستهدف:** المستوى(٣)', set()),
    ('**مستوى النضج المستهدف:** المستوى الثالث (٣/٥)', set()),
])
def test_named_transition_or_parenthesized_level_repairs_only_the_missing_projection(
        structural_application, monkeypatch, target, origin):
    before = _structural_confidence_fixture(trajectory=False)
    reply = target + _CONDITION
    parsed = projection_facts(reply)
    assert parsed.current == origin
    assert [(p.level, p.times) for p in parsed.milestones] == [(Decimal(3), {(18, 18)})]
    assert not parsed.unknown_target
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or reply)
    sections = {'confidence': before}
    assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections['confidence'] == before + '\n\n' + reply
    assert len(calls) == 1


@pytest.mark.parametrize('target', [
    '**مستوى النضج المستهدف:** الانتقال من المستوى الأول إلى المستوى الثالث',
    '**مستوى النضج المستهدف:** المستوى الثالث (٤)',
    '**مستوى النضج المستهدف:** المستوى (٣) (٤)',
    '**مستوى النضج المستهدف:** المستوى الثالث (المستوى غير المصنف)',
    '**مستوى النضج المستهدف:** المستوى المتفوق (٣)',
    '**مستوى النضج المستهدف:** المستوى الثاني خلال ١٨ شهراً.\nمستوى النضج المستهدف: المستوى الثالث',
    'توثق نتائج الاختبار على العينة (٣)',
])
def test_conflicting_or_unbound_numerals_cannot_authorize_a_maturity_level(
        structural_application, monkeypatch, target):
    before = _structural_confidence_fixture(trajectory=False)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **kw: target + _CONDITION)
    sections = {'confidence': before}
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections == {'confidence': before}
