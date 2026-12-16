"""Focused checks for the contract used during staged strategy generation."""
import re
import json

import pytest

from release_engine_v3.pr146_coverage_delta import merge_coverage_delta
from release_engine_v3.pr146_provider_contract import (
    CCC_KPI_REQUIREMENT_AR,
    CCC_ROADMAP_REQUIREMENT_AR,
    provider_foundation_prompt,
    provider_section_contract,
)
from tests.test_pr146_arabic_source_preservation import structural_application
from tests.test_pr146_ccc_delta_guide_identity import case, ccc_payload


@pytest.mark.parametrize('section,requirement', [
    ('kpis', CCC_KPI_REQUIREMENT_AR), ('roadmap', CCC_ROADMAP_REQUIREMENT_AR),
])
def test_cloud_clauses_follow_requested_framework_not_unrelated_sections(section, requirement):
    assert requirement in provider_section_contract(section, selected_ccc=True)
    assert requirement not in provider_section_contract(section, selected_ccc=False)
    assert requirement not in provider_section_contract('vision', selected_ccc=True)


def test_foundation_boundary_refuses_ambiguous_prompts():
    with pytest.raises(ValueError, match='provider_foundation_boundary_invalid'):
        provider_foundation_prompt('late and late', 'late')
    with pytest.raises(ValueError, match='provider_foundation_instruction_missing'):
        provider_foundation_prompt('opening clause late', 'late')


def test_foundation_does_not_spend_vision_budget_on_pillars():
    directive = 'اكتب الأقسام السبعة التالية بالترتيب وافصل بينها بعلامة [SECTION].'
    pillar_boundary = '\n[SECTION]\n\n## 2. الركائز الاستراتيجية'
    vision_contract = '\n## 1. الرؤية والأهداف\nجدول الأهداف'
    prompt = directive + vision_contract + pillar_boundary + '\nأربع ركائز\n' + 'LATER'
    bounded = provider_foundation_prompt(prompt, 'LATER')
    assert vision_contract in bounded and 'بطاقة التعريف' in bounded
    assert 'القسم الأول فقط' in bounded
    assert '## 2.' not in bounded and 'أربع ركائز' not in bounded and 'LATER' not in bounded
    with pytest.raises(ValueError, match='provider_foundation_pillar_boundary_invalid'):
        provider_foundation_prompt(directive + vision_contract + 'LATER', 'LATER')


@pytest.mark.parametrize('shape', [
    'canonical', 'decorated_outer', 'outer_h3', 'whole_fence', 'no_outer',
    'promoted_capabilities', 'edge_markers', 'section_alias', 'internal_marker',
    'missing_row', 'duplicate_pillar', 'next_section',
    'unrelated_heading', 'misnumbered_pillar', 'partial_fence', 'prose_only',
])
def test_fresh_pillar_admission_preserves_tables_and_rejects_ambiguity(shape):
    import re
    from release_engine_v3.pr146_provider_contract import admit_fresh_pillar_reply
    from tests.test_pr146_arabic_source_preservation import _structural_sections

    src = _structural_sections()['pillars']
    _, _, body = src.partition('\n')
    head = '## 2. الركائز الاستراتيجية'
    candidate = {
        'canonical': head + '\n' + body,
        'decorated_outer': '**٢) الركائز الإستراتيجية:**\n' + body,
        'outer_h3': '### الركائز الاستراتيجية\n' + body,
        'whole_fence': '```markdown\n' + head + '\n' + body.rstrip() + '\n```',
        'no_outer': body,
        'promoted_capabilities': re.sub(r'^### ', '## ', body, flags=re.M),
        'edge_markers': '[SECTION]\n' + head + '\n' + body.rstrip() + '\n[SECTION]',
        'section_alias': '## القسم الثاني: المحاور الاستراتيجية\n' + body,
        'internal_marker': head + '\n' + body.replace(
            '### المرونة واستمرارية الأعمال', '[SECTION]\n### المرونة واستمرارية الأعمال'),
        'missing_row': head + '\n' + body.rsplit('\n|', 2)[0],
        'duplicate_pillar': head + '\n' + body + '\n' + body,
        'next_section': head + '\n' + body + '\n## 3. البيئة التنظيمية\nخارج النطاق',
        'unrelated_heading': head + '\n' + body + '\n## 99. عنوان آخر\nخارج النطاق',
        'misnumbered_pillar': head + '\n' + body.replace(
            '### المرونة واستمرارية الأعمال', '### الركيزة 2: المرونة واستمرارية الأعمال'),
        'partial_fence': '```md\n' + head + '\n' + body,
        'prose_only': head + '\n' + 'وصف بلا جداول. ' * 25,
    }[shape]
    if shape in {'missing_row', 'duplicate_pillar', 'next_section', 'unrelated_heading',
                  'misnumbered_pillar', 'partial_fence', 'prose_only', 'internal_marker'}:
        with pytest.raises(ValueError, match='^pillar_reply_'):
            admit_fresh_pillar_reply(candidate)
    else:
        admitted = admit_fresh_pillar_reply(candidate)
        assert admitted.startswith(head + '\n')
        assert [x for x in admitted.splitlines() if x.startswith('|')] == [
            x for x in src.splitlines() if x.startswith('|')]
        assert [x for x in admitted.splitlines() if x.startswith('### ')] == [
            x for x in src.splitlines() if x.startswith('### ')]


@pytest.mark.parametrize('reply_type', [
    'valid', 'short', 'truncated_unsolicited', 'repairable_vision', 'invalid_vision',
])
def test_vision_and_pillars_get_independent_admission_before_environment(
        structural_application, monkeypatch, reply_type):
    from flask import session
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from tests.test_pr146_arabic_source_preservation import _contract_context, _structural_sections

    class NextSectionReached(BaseException):
        pass

    app = structural_application
    source = _structural_sections()
    # Keep all four headings and truncate the final table mid-response.
    truncated = source['pillars'].rsplit('\n|', 2)[0]
    assert not section_meets_provider_contract('pillars', truncated)
    calls = []

    def first_reply(prompt, *args, **kwargs):
        calls.append('vision')
        assert 'القسم الأول فقط' in prompt
        assert '## 2. الركائز الاستراتيجية' not in prompt
        if reply_type in ('repairable_vision', 'invalid_vision'):
            return '## 1. الرؤية والأهداف\n\n' + (
                'وصف سياق الجهة قائم على معلومات غير كافية لاعتماد الأهداف. ' * 55)
        return (source['vision'] + '\n[SECTION]\n' + truncated
                if reply_type == 'truncated_unsolicited' else source['vision'])

    def repair_vision(sections, lang, **kwargs):
        calls.append('repair_vision')
        assert not section_meets_provider_contract('vision', sections['vision'])
        assert len(sections['vision']) > 200
        if reply_type == 'repairable_vision':
            sections['vision'] = source['vision']

    def stage(*args, **kwargs):
        calls.append(kwargs['section_key'])
        if kwargs['section_key'] == 'pillars':
            assert section_meets_provider_contract('vision', kwargs['sections']['vision'])
            if reply_type == 'truncated_unsolicited':
                assert 'PILLAR_INTAKE_CODES:' in kwargs['validation_error']
                assert 'استمرارية الأعمال' in kwargs['sections']['pillars']
            else:
                assert not kwargs['sections']['pillars'].strip()
            if reply_type in ('valid', 'repairable_vision'):
                from tests.test_pr146_structured_pillars import fixture_json
                assert kwargs['fresh_pillars_json']
                return fixture_json(source['pillars'])
            return '## 2. الركائز الاستراتيجية\nتعذّر إكمال القسم المطلوب.'
        assert reply_type in ('valid', 'repairable_vision') and kwargs['section_key'] == 'environment'
        assert section_meets_provider_contract('pillars', kwargs['sections']['pillars'])
        raise NextSectionReached()

    monkeypatch.setattr(app, 'generate_ai_content', first_reply)
    monkeypatch.setattr(app, 'ai_repair_strategy_section', stage)
    monkeypatch.setattr(app, 'synthesize_objectives_depth', repair_vision)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context(
            '/api/generate-strategy', method='POST', json=_contract_context()):
        session['user_id'] = 146
        if reply_type in ('valid', 'repairable_vision'):
            with pytest.raises(NextSectionReached):
                app.api_generate_strategy()
        else:
            response, status = app.api_generate_strategy()
            assert status == 422
            payload = response.get_json()
            assert payload['strategy_id'] is None
            key = 'vision' if reply_type == 'invalid_vision' else 'pillars'
            assert payload['blocking_errors'] == [f'strategy_generation_stage_incomplete:{key}']
        expected = ['vision']
        if reply_type in ('repairable_vision', 'invalid_vision'):
            expected.append('repair_vision')
        if reply_type != 'invalid_vision':
            expected.append('pillars')
        if reply_type in ('valid', 'repairable_vision'):
            expected.append('environment')
        assert calls == expected


@pytest.mark.parametrize('cloud_scope', [False, True])
def test_valid_typed_kpi_can_still_fail_operational_cloud_gate(structural_application, cloud_scope):
    source, _, guides, plan, _ = case()
    app = structural_application
    payload = ccc_payload()
    if not cloud_scope:
        payload['row'].update(
            indicator='نسبة المصادقة متعددة العوامل للحسابات المميزة في المقر',
            formula='عدد حسابات المقر ذات MFA مختبر / إجمالي حسابات المقر المميزة × 100',
            source='مستودع التقارير السحابية وسجل اختبار MFA',
            owner='مدير الهوية السحابية',
        )
    candidate = merge_coverage_delta(plan, json.dumps(payload, ensure_ascii=False))
    assert all(guide in candidate for guide in guides)
    assert app._pr146_kpi_guides_complete(candidate, 'ar')
    from tests.test_pr146_ccc_delta_guide_identity import HEADER
    new_row = next(line for line in candidate.splitlines() if line.startswith('| 13 |'))
    assert bool(app._pr146_ccc_executable_evidence({'kpis': HEADER + '\n' + new_row})['measurable_kpi']) is cloud_scope


@pytest.mark.parametrize('supply_corrected_roadmap', [False, True])
@pytest.mark.parametrize('prefilled_in_foundation', [False, True])
def test_nonempty_roadmap_cannot_start_dependent_kpis_before_coverage_admission(
        structural_application, monkeypatch, supply_corrected_roadmap, prefilled_in_foundation):
    from flask import session
    from tests.test_pr146_arabic_source_preservation import (
        _contract_context, _environment_additions, _structural_sections,
    )

    class StopAtKpis(BaseException):
        pass

    app = structural_application
    context = _contract_context()
    sections = _structural_sections()
    sections['environment'] += '\n\n' + _environment_additions()
    headings = app._CANONICAL_SECTION_HEADINGS['ar']
    good = headings['roadmap'] + '\n' + sections['roadmap'].split('\n', 1)[1]
    # Keep a correct outer heading and long prose, but omit the actionable
    # table entirely: no cloud capability row with owner, timing or output.
    bad = headings['roadmap'] + '\n\n' + (
        'تغطي خارطة التنفيذ حوكمة السحابة والمسؤولية المشتركة والهوية السحابية دون تحديد نشاط تنفيذي. ' * 7)
    assert len(bad) > 200
    assert 'selected_framework_coverage_missing:CCC:executable_roadmap' in (
        app._pr146_roadmap_intake_defects(bad, 'ar', context['frameworks']))
    assert not app._pr146_roadmap_intake_defects(good, 'ar', context['frameworks'])
    calls = []

    def first_reply(*args, **kwargs):
        calls.append('foundation')
        draft = '\n[SECTION]\n'.join(sections[k] for k in ('vision', 'pillars', 'environment', 'gaps'))
        return draft + '\n[SECTION]\n' + bad if prefilled_in_foundation else draft

    def stage(*args, **kwargs):
        key = kwargs['section_key']
        calls.append(key)
        if key == 'roadmap':
            if calls.count('roadmap') == 1:
                assert not kwargs['sections'].get('roadmap')
                return bad
            assert 'ROADMAP_INTAKE_CODES:' in kwargs.get('validation_error', '')
            assert not kwargs['sections'].get('roadmap')
            return good if supply_corrected_roadmap else bad
        if key == 'kpis':
            assert supply_corrected_roadmap
            assert kwargs['sections']['roadmap'].strip() == good.strip()
            raise StopAtKpis()
        raise AssertionError(key)

    monkeypatch.setattr(app, 'generate_ai_content', first_reply)
    monkeypatch.setattr(app, 'ai_repair_strategy_section', stage)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context('/api/generate-strategy', method='POST', json=context):
        session['user_id'] = 146
        if supply_corrected_roadmap:
            with pytest.raises(StopAtKpis):
                app.api_generate_strategy()
            assert calls == ['foundation', 'roadmap', 'roadmap', 'kpis']
        else:
            response, status = app.api_generate_strategy()
            assert status == 422
            assert response.get_json()['strategy_id'] is None
            assert response.get_json()['blocking_errors'] == ['strategy_generation_stage_incomplete:roadmap']
            assert calls == ['foundation', 'roadmap', 'roadmap']


@pytest.mark.parametrize('corrected', [True, False])
def test_vision_placeholder_is_repaired_or_refused_before_dependent_calls(
        structural_application, monkeypatch, corrected):
    from flask import session
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from tests.test_pr146_arabic_source_preservation import _contract_context, _structural_sections

    class NextSectionReached(BaseException):
        pass

    app = structural_application
    source = _structural_sections()
    good = source['vision']
    bad = good + '\n\n### السياق التنظيمي\nمبرر القياس: غير محدد.'
    assert section_meets_provider_contract('vision', good)
    assert not section_meets_provider_contract('vision', bad)
    calls = []

    def provider(prompt, *args, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            return bad + '\n[SECTION]\n' + source['pillars']
        if len(calls) == 2:
            assert 'so_unresolved_placeholder' in prompt
            return good if corrected else bad
        assert corrected
        assert len(calls) == 3
        raise NextSectionReached()

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context(
            '/api/generate-strategy', method='POST', json=_contract_context()):
        session['user_id'] = 146
        if corrected:
            with pytest.raises(NextSectionReached):
                app.api_generate_strategy()
            assert len(calls) == 3
        else:
            response, status = app.api_generate_strategy()
            assert status == 422
            assert response.get_json()['strategy_id'] is None
            assert response.get_json()['placeholder_sections'] == ['vision']
            assert len(calls) == 2


@pytest.mark.parametrize('corrected', [True, False])
def test_foundation_pillar_title_is_admitted_before_other_generation(
        structural_application, monkeypatch, corrected):
    from flask import session
    from release_engine_v3.pr146_provider_contract import (
        provider_pillar_contract_defects, section_meets_provider_contract,
    )
    from tests.test_pr146_arabic_source_preservation import _contract_context, _structural_sections

    class NextSectionReached(BaseException):
        pass

    app = structural_application
    source = _structural_sections()
    good = source['pillars']
    bad = good.replace('### المرونة واستمرارية الأعمال', '### الجاهزية المؤسسية', 1)
    assert bad != good
    assert {'pillar_required_title_missing:4', 'pillar_missing_capability_family'} <= set(
        provider_pillar_contract_defects(bad))
    assert section_meets_provider_contract('pillars', good)
    calls = []

    def first_reply(*args, **kwargs):
        calls.append('foundation')
        return source['vision'] + '\n[SECTION]\n' + bad

    def stage(*args, **kwargs):
        key = kwargs['section_key']
        calls.append(key)
        if key == 'pillars':
            assert 'pillar_required_title_missing:4' in kwargs['validation_error']
            return good if corrected else bad
        assert key == 'environment'
        assert corrected and kwargs['sections']['pillars'].strip() == good.strip()
        raise NextSectionReached()

    monkeypatch.setattr(app, 'generate_ai_content', first_reply)
    monkeypatch.setattr(app, 'ai_repair_strategy_section', stage)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context(
            '/api/generate-strategy', method='POST', json=_contract_context()):
        session['user_id'] = 146
        if corrected:
            with pytest.raises(NextSectionReached):
                app.api_generate_strategy()
            assert calls == ['foundation', 'pillars', 'environment']
        else:
            response, status = app.api_generate_strategy()
            assert status == 422
            assert response.get_json()['strategy_id'] is None
            assert response.get_json()['blocking_errors'] == ['strategy_generation_stage_incomplete:pillars']
            assert calls == ['foundation', 'pillars']


def _fresh_classification_collision_fixture():
    from tests.test_pr146_arabic_source_preservation import _structural_sections

    clean = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].strip()
    lines = clean.splitlines()
    classification = next(line for line in lines if line.startswith('| 9 |'))
    supplier = next(line for line in lines if line.startswith('| 12 |'))
    repeated = classification.replace('| 9 |', '| 12 |', 1).replace(
        'داخل المنطقة المعتمدة', 'داخل المناطق المعتمدة', 1)
    duplicate = clean.replace(supplier, repeated, 1)
    index = next(i for i, line in enumerate(lines) if line.startswith('| # |'))
    repair = '\n'.join([lines[index], lines[index + 1], supplier])
    return duplicate, repair, supplier


@pytest.mark.parametrize('outcome', ['corrected', 'repeat', 'protected_id', 'cloud_regression', 'extra_row', 'same_formula'])
def test_fresh_classification_collision_edits_only_one_source_row(
        structural_application, outcome):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract

    app = structural_application
    duplicate, reply, supplier = _fresh_classification_collision_fixture()
    original = app._pr146_missing_kpi_section('', duplicate, 'ar')
    calls = []
    if outcome == 'cloud_regression':
        from unittest.mock import patch
        # Negative below checks actual callback behavior; mock only the
        # independently tested coverage classifier to isolate regressions.
        proof = app._pr146_ccc_executable_evidence

    def request(**feedback):
        plan = feedback['kpi_collision_plan']
        calls.append(plan)
        assert plan.replaceable == ('9', '12') and plan.missing_family == 'third_party_risk'
        if outcome == 'repeat':
            conflicting = next(line for line in duplicate.splitlines() if line.startswith('| 12 |'))
            return reply.replace(supplier, conflicting)
        if outcome == 'protected_id':
            return reply.replace('| 12 |', '| 8 |', 1)
        if outcome == 'extra_row':
            return reply + '\n' + supplier.replace('| 12 |', '| 13 |', 1)
        if outcome == 'same_formula':
            conflict = next(line for line in original.splitlines() if line.startswith('| 9 |'))
            cells = supplier.split('|')
            cells[5] = conflict.split('|')[5].replace(' / ', ' ÷ ')
            return reply.replace(supplier, '|'.join(cells))
        return reply

    if outcome == 'corrected':
        result = app._pr146_validate_missing_kpi_proposal('', duplicate, 'ar', request)
        assert result == original.replace(next(
            line for line in original.splitlines() if line.startswith('| 12 |')), supplier, 1)
        assert section_meets_provider_contract('kpis', result)
    elif outcome == 'cloud_regression':
        def parse_coverage(data):
            return {'measurable_kpi': [] if supplier in data['kpis'] else [True]}
        with patch.object(app, '_pr146_ccc_executable_evidence', parse_coverage):
            with pytest.raises(app._Pr146FreshKpiProposalError, match='kpi_collision_cloud_coverage_regressed'):
                app._pr146_validate_missing_kpi_proposal('', duplicate, 'ar', request)
        assert app._pr146_ccc_executable_evidence == proof
    else:
        with pytest.raises(app._Pr146FreshKpiProposalError):
            app._pr146_validate_missing_kpi_proposal('', duplicate, 'ar', request)
    assert len(calls) == 1


@pytest.mark.parametrize('corrected', [True, False])
def test_staged_worker_resolves_classification_before_maturity_or_refuses_save(
        structural_application, monkeypatch, corrected):
    from flask import session
    from tests.test_pr146_arabic_source_preservation import _contract_context, _structural_sections

    class ConfidenceReached(BaseException):
        pass

    app = structural_application
    sections = _structural_sections()
    duplicate, repair, supplier = _fresh_classification_collision_fixture()
    calls = []

    def provider(prompt, *args, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            # Leave KPI and confidence out so the normal staged route uses
            # its real per-section provider prompt and admission code.
            return '\n[SECTION]\n'.join(sections[k] for k in (
                'vision', 'pillars', 'environment', 'gaps', 'roadmap'))
        if 'PR146_KPI_CLASSIFICATION_COLLISION' in prompt:
            assert 'مخاطر الموردين' in prompt and supplier not in prompt
            return repair if corrected else duplicate
        if 'خطة الجدول الجديد' in prompt:
            return duplicate
        if '## 7. تقييم الثقة والمخاطر' in prompt:
            assert corrected
            raise ConfidenceReached()
        raise AssertionError('unexpected provider call')

    import tests.test_pr146_arabic_source_preservation as fixtures
    sections['environment'] += '\n\n' + fixtures._environment_additions()
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context(
            '/api/generate-strategy', method='POST', json=_contract_context()):
        session['user_id'] = 146
        if corrected:
            with pytest.raises(ConfidenceReached):
                app.api_generate_strategy()
            assert len(calls) == 4
        else:
            response, status = app.api_generate_strategy()
            assert status == 422
            assert response.get_json()['strategy_id'] is None
            assert response.get_json()['error_code'] == 'kpi_fresh_proposal_contract_failed'
            assert len(calls) == 3

@pytest.mark.parametrize('level', ('##', '###'))
def test_known_full_governance_alias_keeps_provider_rows(level):
    from release_engine_v3.pr146_provider_contract import admit_fresh_pillar_reply
    from tests.test_pr146_arabic_source_preservation import _structural_sections

    source = _structural_sections()['pillars']
    old = '### حوكمة ونموذج التشغيل'
    alias = 'حوكمة الأمن السيبراني ونموذج التشغيل'
    assert source.count(old) == 1
    reply = source.replace(old, f'{level} {alias}', 1)
    admitted = admit_fresh_pillar_reply(reply)
    assert f'### {alias}' in admitted
    assert [line for line in reply.splitlines(keepends=True) if line.startswith('|')] == [
        line for line in admitted.splitlines(keepends=True) if line.startswith('|')]


@pytest.mark.parametrize('title,error', (
    ('البيئة التنظيمية', 'pillar_reply_foreign_section'),
    ('ملحق حوكمة الأمن السيبراني ونموذج التشغيل', 'pillar_reply_unexpected_section'),
))
def test_major_foreign_heading_is_not_imported_as_a_pillar(title, error):
    from release_engine_v3.pr146_provider_contract import admit_fresh_pillar_reply
    from tests.test_pr146_arabic_source_preservation import _structural_sections

    source = _structural_sections()['pillars']
    with pytest.raises(ValueError, match=f'^{error}$'):
        admit_fresh_pillar_reply(source.replace('### حوكمة ونموذج التشغيل', f'## {title}', 1))


@pytest.mark.parametrize('size,already_complete', [(12, 0), (14, 0), (14, 2), (16, 0), (17, 0)])
@pytest.mark.parametrize('has_duplicate', [False, True])
def test_fresh_kpi_intake_and_guide_planner_share_capacity(
        structural_application, size, already_complete, has_duplicate):
    from release_engine_v3.pr146_gap_guides import MAX_GUIDES_PER_BATCH
    from release_engine_v3.pr146_kpi_guides import guide_batches, guide_request
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from tests.test_pr146_arabic_source_preservation import _structural_sections
    from tests.test_pr146_kpi_batches import _guide_blocks

    app = structural_application
    full = _structural_sections()['kpis']
    original = full.split('### أدلة تقييم مؤشرات الأداء', 1)[0].strip()
    lines = original.splitlines()
    extra = []
    titles = ('سجل الأصول الحرجة', 'استثناءات الصلاحيات', 'خدمات الاستضافة', 'دفعات السجلات', 'وصول الموردين')
    for n, label in enumerate(titles[:size-12], 13):
        extra.append(f'| {n} | نسبة مراجعات {label} الموثقة | KPI | ≥ 90% | '
                     f'عدد مراجعات {label} الموقعة / إجمالي مراجعات {label} المجدولة × 100 | '
                     f'سجل مراجعات {label} | شهري | مدير الخدمة الرقمية |')
    repaired = (original + '\n' + '\n'.join(extra)).rstrip()
    originals = _guide_blocks(full)
    present = {str(i) for i in range(1, already_complete + 1)}
    if present:
        repaired += '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(
            originals[str(i)] for i in range(1, already_complete + 1))
    assert section_meets_provider_contract('kpis', repaired)
    if has_duplicate:
        racing = next(line for line in lines if line.startswith('| 7 |'))
        baseline = next(line for line in lines if line.startswith('| 12 |'))
        candidate = original.replace(baseline, racing.replace('| 7 |', '| 12 |', 1), 1)
    else:
        candidate = repaired
    calls = []
    def response(**kwargs):
        calls.append(kwargs)
        assert 'kpi_duplicate_family:awareness_phishing' in kwargs['kpi_main_defects']
        return repaired

    if size == 17:
        with pytest.raises(app._Pr146FreshKpiProposalError, match='kpi_fresh_guide_budget_exceeded'):
            app._pr146_validate_missing_kpi_proposal('', candidate, 'ar', response)
    else:
        outcome = app._pr146_validate_missing_kpi_proposal('', candidate, 'ar', response)
        assert all(line in outcome for line in extra)
        count, bound = app._pr146_kpi_guide_sources(outcome, 'ar')
        plan = guide_request(outcome, 'ar', bound, app._PER_KPI_GUIDE_HEADING_RE,
                             app._KPI_GUIDES_HEADING_RE)
        batches = guide_batches(plan, {}, MAX_GUIDES_PER_BATCH)
        assert count == size
        pending = size - already_complete
        expected = [min(4, pending - i) for i in range(0, pending, 4)]
        assert [len(batch['pending']) for batch, _ in batches] == expected
        assert {row for batch, _ in batches for row in batch['pending']} == (
            {str(i) for i in range(1, size + 1)} - present)
        guide_steps = originals['1'].split('\n', 1)[1].split('**الصيغة:**', 1)[0]
        calls_for_guides = []
        def provider(*, kpi_guide_request):
            needed = kpi_guide_request['pending']
            calls_for_guides.append(list(needed))
            return '\n\n'.join(
                f"#### دليل تقييم المؤشر رقم {number}: {row['indicator']}\n"
                + guide_steps.replace('1-', f'{number}-') + f"**الصيغة:** {row['formula']}"
                for number, (row, _) in needed.items())
        completed = app._pr146_structural_kpi_candidate(outcome, 'ar', provider)
        assert [len(rows) for rows in calls_for_guides] == expected
        assert completed.startswith(outcome)
        assert app._pr146_kpi_guides_complete(completed, 'ar')

    assert len(calls) == int(has_duplicate)


@pytest.mark.parametrize('reply_kind', ['valid', 'wrong_id', 'same_measure', 'extra_row', 'cloud_regression'])
def test_failed_reproposal_repairs_only_overlapping_awareness_and_response_rows(
        structural_application, monkeypatch, reply_kind):
    from release_engine_v3.pr146_provider_contract import (
        provider_section_contract_defects, section_meets_provider_contract,
    )
    from release_engine_v3.pr146_kpi_collision import repeated_measure_prompt
    from tests.test_pr146_arabic_source_preservation import _structural_sections

    app = structural_application
    clean = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].strip()
    lines = clean.splitlines()
    by_id = {line.split('|')[1].strip(): line for line in lines if re.match(r'^\| \d+ \|', line)}
    header = next(i for i, line in enumerate(lines) if line.startswith('| # |'))
    awareness = next(line for line in by_id.values() if 'التصيد' in line and 'التوعية' in line)
    mttr = next(line for line in by_id.values() if 'MTTR' in line)
    copied = lambda row, n: re.sub(r'^\| \d+ \|', f'| {n} |', row)
    candidate = '\n'.join([clean, copied(awareness, 13), copied(mttr, 14)])
    duplicate_codes = set(provider_section_contract_defects('kpis', candidate, 'ar'))
    assert duplicate_codes == {'kpi_duplicate_metric_labels', 'kpi_duplicate_family:awareness_phishing',
                               'kpi_duplicate_family:incident_response_mttr'}
    reproposal = '\n'.join([clean.replace('غيم-73', 'نسخة-ثانية'), copied(awareness, 13)])
    row13 = ('| 13 | نسبة مراجعات الأصول الحرجة الموثقة | KPI | ≥ 90% | '
             'عدد مراجعات الأصول الموقعة / إجمالي مراجعات الأصول المجدولة × 100 | '
             'سجل مراجعات الأصول | شهري | مدير الخدمة الرقمية |')
    row14 = ('| 14 | نسبة مراجعات صلاحيات الدعم الموثقة | KPI | ≥ 90% | '
             'عدد مراجعات صلاحيات الدعم المعتمدة / إجمالي مراجعات صلاحيات الدعم المجدولة × 100 | '
             'سجل صلاحيات الدعم | شهري | مدير الخدمة الرقمية |')
    reply_rows = [row13, row14]
    if reply_kind == 'wrong_id':
        reply_rows[0] = row13.replace('| 13 |', '| 2 |', 1)
    elif reply_kind == 'same_measure':
        cells = row13.split('|')
        cells[5] = awareness.split('|')[5]
        reply_rows[0] = '|'.join(cells)
    elif reply_kind == 'extra_row':
        reply_rows.append(row14.replace('| 14 |', '| 15 |', 1))
    reply = '\n'.join([*lines[header:header + 2], *reply_rows])
    calls = []

    if reply_kind == 'cloud_regression':
        monkeypatch.setattr(app, '_pr146_ccc_executable_evidence',
                            lambda sections: {'measurable_kpi': [] if row13 in sections['kpis'] else ['proof']})

    def request(**kwargs):
        calls.append(kwargs)
        if 'kpi_main_defects' in kwargs:
            return reproposal
        plan = kwargs['kpi_collision_plan']
        assert plan.replaceable == ('13', '14')
        assert set(plan.protected) == set(by_id)
        prompt = repeated_measure_prompt(plan, {'organization': 'جهة تجريبية'})
        assert 'معرفات الصفوف المطلوبة: 13، 14' in prompt
        assert 'جهة تجريبية' in prompt
        return reply

    if reply_kind == 'valid':
        result = app._pr146_validate_missing_kpi_proposal('', candidate, 'ar', request)
        assert section_meets_provider_contract('kpis', result)
        assert all(line in result for line in by_id.values())
        assert row13 in result and row14 in result and 'نسخة-ثانية' not in result
    else:
        with pytest.raises(app._Pr146FreshKpiProposalError, match='kpi_repeated_repair_'):
            app._pr146_validate_missing_kpi_proposal('', candidate, 'ar', request)
    assert len(calls) == 2
