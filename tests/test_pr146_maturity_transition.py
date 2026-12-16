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


def _missing_baseline_and_target(*, with_risk):
    from tests.test_pr146_arabic_source_preservation import _single_unlinked_risk

    if with_risk:
        source, treatment, response, suffix = _single_unlinked_risk()
        source = source.split('\r\n\r\n**مسار تطور النضج:')[0]
    else:
        source = _structural_confidence_fixture(trajectory=False)
        treatment = response = suffix = None
    source = source.replace(
        'مستوى النضج الحالي تطويري ويتطلب إثبات التنفيذ الفعلي للضوابط.',
        'يتطلب إثبات التنفيذ الفعلي للضوابط مراجعة سجل المخرجات.')
    return source, treatment, response, suffix


@pytest.mark.parametrize('with_risk', [False, True])
def test_missing_baseline_uses_explicit_form_level_and_only_repairs_needed_spans(
        structural_application, monkeypatch, with_risk):
    import json

    from tests.test_pr146_arabic_source_preservation import _bounded_maturity_reply
    app = structural_application
    before, treatment, risk_reply, suffix = _missing_baseline_and_target(with_risk=with_risk)
    defects = app._pr146_confidence_contract_defects(before, 'ar', 'consulting')
    assert {'confidence_maturity_current_missing', 'confidence_maturity_trajectory_missing'} <= set(defects)
    calls = []

    def provider(prompt, **options):
        calls.append(prompt)
        if 'استكمل عائلة الضوابط لخطر واحد' in prompt:
            assert with_risk
            return risk_reply
        assert options.get('structured_maturity') is True
        payload = json.loads(prompt.split('\n', 1)[1])
        assert payload['source_current_levels'] == ['2']
        assert 'مستوى النضج الحالي: المستوى 2.' in payload['maturity_source']
        return _bounded_maturity_reply(intent='progress')

    sections = {'confidence': before}
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    context = _contract_context(maturity_level='developing')
    assert _run_structural_repair(app, sections, 'confidence', context)
    assert len(calls) == (2 if with_risk else 1)
    expected_source = before.replace(treatment, treatment + suffix) if with_risk else before
    gap = '\r\n\r\n' if with_risk else '\n\n'
    after = sections['confidence']
    assert after.startswith(expected_source + gap + 'مستوى النضج الحالي: المستوى 2.' + gap)
    assert projection_facts(after).complete
    assert app._pr146_confidence_contract_defects(after, 'ar', 'consulting') == []
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

    frozen = CanonicalStrategyDocument()
    assert bind_provider_confidence(after, 'ar', frozen) == after
    assert frozen.confidence_score == '78%'
    assert len(frozen.risk_register) == (7 if with_risk else 6)
    assert not _run_structural_repair(app, sections, 'confidence', context)


@pytest.mark.parametrize('current,target', [
    ('**مستوى النضج الحالي:** المستوى الثاني', '**مستوى النضج المستهدف:** المستوى الثالث'),
    ('__مستوى النضج الحالي:__ المستوى ٢', '__المستوى المستهدف:__ المستوى ٣'),
    ('مستوى النضج الحالي: **المستوى ٢**', 'مستوى النضج المستهدف: **المستوى ٣**'),
])
def test_markdown_role_delimiters_do_not_hide_actual_current_and_target(current, target):
    prose = current + '.\n\n' + target + _CONDITION
    facts = projection_facts(prose)
    assert facts.current == {Decimal(2)}
    assert [(m.level, m.times) for m in facts.milestones] == [(Decimal(3), {(18, 18)})]
    assert facts.complete


@pytest.mark.parametrize('previous,form_value', [
    ('', None),
    ('', '2'),
    ('', 'unrecognized'),
    ('مستوى النضج الحالي: غير معروف.', 'developing'),
    ('لم يوثق تقييم نضج سابق.', 'developing'),
    ('### مستوى النضج الحالي\nمستوى غير قابل للتقييم.', 'developing'),
    ('مستوى النضج الحالي: المستوى الأول.\nمستوى النضج الحالي: المستوى الثاني.', 'developing'),
    ('مستوى النضج الحالي: المستوى الأول.', 'developing'),
    ('مستوى النضج المستهدف: مستوى متقدم.', 'developing'),
])
def test_missing_form_baseline_never_replaces_a_claim_or_invents_a_default(previous, form_value):
    from release_engine_v3.pr146_maturity import missing_form_baseline

    assert missing_form_baseline(previous, form_value) is None


def test_joint_risk_and_baseline_patch_is_atomic_when_target_evidence_is_unbound(
        structural_application, monkeypatch):
    from tests.test_pr146_arabic_source_preservation import _bounded_maturity_reply

    app = structural_application
    before, _, risk_reply, _ = _missing_baseline_and_target(with_risk=True)
    calls = []

    def provider(prompt, **options):
        calls.append(prompt)
        if 'استكمل عائلة الضوابط لخطر واحد' in prompt:
            return risk_reply
        assert options.get('structured_maturity') is True
        return _bounded_maturity_reply(evidence_ref='risk:999')

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'confidence': before}
    with pytest.raises(app.RepairError, match='maturity_projection_incomplete:evidence_ref'):
        _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert len(calls) == 2
    assert sections == {'confidence': before}


@pytest.mark.parametrize('target,accepted', [
    ('المُحدَّد (٣)', True),
    ('المُعرَّف (٣)', True),
    ('المُحدَّد (٤)', False),
    ('المتقدم (٣)', False),
])
def test_explicit_named_level_still_requires_agreeing_numeric_alias(target, accepted):
    facts = projection_facts('مستوى النضج الحالي: المستوى النامي (٢).\n\n'
                             + 'مستوى النضج المستهدف: المستوى ' + target + _CONDITION)
    assert facts.current == {Decimal(2)}
    assert facts.complete is accepted


def test_unbound_source_target_is_refused_before_any_append_only_provider_call(
        structural_application, monkeypatch):
    app = structural_application
    before = (_structural_confidence_fixture(trajectory=False)
              + '\n\nمستوى النضج المستهدف: المستوى المتقدم (٣)' + _CONDITION)
    assert projection_facts(before).unknown_target

    def never_called(*args, **kwargs):
        raise AssertionError('An append-only repair cannot fix an unresolved source target')

    monkeypatch.setattr(app, 'generate_ai_content', never_called)
    sections = {'confidence': before}
    with pytest.raises(app.RepairError, match='maturity_projection_source_target_unbound'):
        _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert sections == {'confidence': before}
