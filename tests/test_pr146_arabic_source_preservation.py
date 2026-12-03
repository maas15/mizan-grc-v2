"""Offline regressions for source words passing through the actual Arabic gates."""

from __future__ import annotations

import pytest

from release_engine.arabic_language_gate import (
    _find_residues,
    apply_arabic_final_gate,
    repair_arabic_canonical_text_before_freeze,
)


def _source(description):
    return (
        '## تحليل الفجوات\r\n\r\n'
        '| # | الفجوة | الوصف | الأولوية | الحالة |\r\n'
        '|---|---|---|---|---|\r\n'
        f'| 6 | ملكية الخدمة | {description} | عالية | مفتوحة |  \r\n'
    )


def _assert_gate_results(source, expected):
    for gate, passed_key in (
        (apply_arabic_final_gate, 'arabic_quality_passed'),
        (repair_arabic_canonical_text_before_freeze, 'arabic_canonical_repair_passed'),
    ):
        repaired, diagnostic = gate({'gaps': source}, lang='ar')
        assert repaired == {'gaps': expected}
        assert diagnostic[passed_key]
        assert diagnostic['residues_after'] == []
        repeated, repeated_diagnostic = gate(repaired, lang='ar')
        assert repeated == repaired
        assert repeated_diagnostic[passed_key]
        assert repeated_diagnostic['residues_after'] == []


@pytest.mark.parametrize('word', [
    'المستفيدة', 'المستفيد', 'المستفيدون', 'المستفيدين', 'المستفيدات',
    'مستفيدة', 'والمستفيدة', 'للمستفيدين',
])
def test_beneficiary_words_keep_exact_source_bytes_through_arabic_gates(word):
    source = _source('الجهة ' + word)
    assert _find_residues(source) == []
    _assert_gate_results(source, source)


def test_existing_protected_words_are_not_reported_as_residues():
    source = _source('الشفافية والاتفاقية والإضافية والكافية')
    assert _find_residues(source) == []
    _assert_gate_results(source, source)


@pytest.mark.parametrize('bad,good', [
    ('الخدمةفيها', 'الخدمة فيها'),
    ('المستفيدةفيها', 'المستفيدة فيها'),
    ('المستفيدةمعها', 'المستفيدة معها'),
    ('الشفافيةفيها', 'الشفافية فيها'),
    ('للتعاملمع المخاطر', 'للتعامل مع المخاطر'),
])
def test_real_glue_including_after_protected_words_is_repaired_and_idempotent(bad, good):
    source = _source(bad)
    expected = _source(good)
    assert _find_residues(source)
    _assert_gate_results(source, expected)
    assert _find_residues(expected) == []


# Exercise the real prompt and synthesis boundaries. Only the provider and
# account lookups are replaced; no generated strategy content is manufactured.
class _PromptBoundaryReached(BaseException):
    pass


_CONTRACT_FRAMEWORKS = ['nca_ecc', 'nca_dcc', 'nca_ccc']
_CONTRACT_HEADERS = {
    'vision': '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |',
    'pillars': '| المبادرة | الوصف | المخرج المتوقع | المسؤول |',
    'roadmap': '| المرحلة | الفترة | المبادرة | المسؤول | المخرج المتوقع | الإطار المرتبط |',
    'kpis': '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |',
}


def _contract_context(**changes):
    context = {
        'domain': 'Cyber Security', 'language': 'ar',
        'document_type': 'strategy', 'doc_subtype': 'technical',
        'generation_mode': 'consulting',
        'requested_frameworks': list(_CONTRACT_FRAMEWORKS),
        'frameworks': list(_CONTRACT_FRAMEWORKS),
        'org_name': 'جهة اختبار العقد', 'sector': 'Government',
        'organization_size': 'Medium', 'maturity_level': 'developing',
        'org_structure': 'Dedicated cybersecurity team',
        'technologies': ['SIEM'], 'challenges': 'Cloud service ownership',
    }
    context.update(changes)
    return context


@pytest.fixture
def contract_application(monkeypatch, tmp_path):
    import socket

    def forbidden(*args, **kwargs):
        raise AssertionError('This contract regression must not use a provider or network')

    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    for key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY',
                'GROQ_API_KEY', 'GEMINI_API_KEY', 'DEEPSEEK_API_KEY'):
        monkeypatch.setenv(key, '')
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('ADMIN_PASSWORD', 'test-admin-password')
    monkeypatch.setenv('SECRET_KEY', 'test-secret-key')
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'contract.db'))
    import app as application
    import requests
    monkeypatch.setattr(requests.sessions.Session, 'request', forbidden)
    monkeypatch.setattr(application, 'generate_ai_content', forbidden)
    monkeypatch.setattr(application, 'ai_repair_strategy_section', forbidden)
    return application


def _capture_initial_prompt(application, monkeypatch, payload):
    captured = []

    def capture(prompt, language='en', **kwargs):
        captured.append((prompt, language, kwargs))
        raise _PromptBoundaryReached()

    monkeypatch.setattr(application, 'generate_ai_content', capture)
    monkeypatch.setattr(application, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(application, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(application, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(application, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(application, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(application, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with application.app.test_request_context('/api/generate-strategy', method='POST',
                                              json=payload):
        from flask import session
        session['user_id'] = 146
        with pytest.raises(_PromptBoundaryReached):
            application.api_generate_strategy()
    assert len(captured) == 1
    prompt, language, kwargs = captured[0]
    assert language == payload['language']
    assert kwargs['content_type'] == 'strategy'
    return prompt


@pytest.mark.parametrize('omit_mode', [False, True], ids=['explicit-consulting', 'api-default'])
def test_initial_provider_prompt_uses_canonical_counts_and_headers(
        contract_application, monkeypatch, omit_mode):
    from release_engine_v3.document_quality_spec import REQUIRED_SO_FAMILIES
    context = _contract_context()
    if omit_mode:
        context.pop('generation_mode')
    prompt = _capture_initial_prompt(contract_application, monkeypatch, context)
    missing = [key for key, header in _CONTRACT_HEADERS.items() if header not in prompt]
    missing.extend(family for family in REQUIRED_SO_FAMILIES if family not in prompt)
    assert not missing, f'Missing canonical initial-prompt contract: {missing}'
    contradictions = [text for text in (
        'أنشئ 5-7 أهداف', 'إذا كان هناك 7 أهداف، اكتب 7 صفوف KPI',
        'مؤشر واحد لكل هدف استراتيجي', 'كل صف يجب أن يحتوي على 4 خلايا مكتملة',
        '| # | النشاط | المسؤول | الجدول الزمني | المخرج |',
        '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |',
        '| # | وصف المؤشر | القيمة المستهدفة | صيغة الاحتساب | المبرر | الإطار الزمني |',
    ) if text in prompt]
    assert not contradictions, f'Contradictory initial-prompt instructions: {contradictions}'
    assert '12 صفوف مبادرات إجمالاً' in prompt
    assert '10 صفوف مؤشرات أداء مستقلة' in prompt
    assert '8 بالضبط' in prompt


@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'}, {'generation_mode': 'assurance'},
    {'doc_subtype': 'board'}, {'document_type': 'gap_assessment'},
    {'domain': 'Data Management'}, {'language': 'en'},
    {'requested_frameworks': ['nca_ecc', 'nca_dcc'], 'frameworks': ['nca_ecc', 'nca_dcc']},
    {'requested_frameworks': [], 'frameworks': list(_CONTRACT_FRAMEWORKS)},
], ids=['drafting', 'assurance', 'board', 'gap-assessment', 'data', 'english',
        'ecc-dcc', 'empty-request-overrides-derived-ccc'])
def test_initial_prompt_keeps_other_contexts_on_existing_contract(
        contract_application, monkeypatch, changes):
    context = _contract_context(**changes)
    prompt = _capture_initial_prompt(contract_application, monkeypatch, context)
    assert 'العقد البنيوي للقسم' not in prompt
    if context['language'] == 'ar':
        assert 'أنشئ 5-7 أهداف' in prompt
        assert '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |' in prompt


def _main_table_count(text, count):
    import re
    return '\n'.join(line for line in text.splitlines()
                     if not (re.match(r'^\|\s*(\d+)\s*\|', line)
                             and int(re.match(r'^\|\s*(\d+)\s*\|', line)[1]) > count))


def _contract_sections():
    import re
    from tests.fixtures.pr146_provider_strategy import provider_sections
    sections = provider_sections()
    # Derive the fixture's actual KPI IDs. Synthetic guide bodies only ensure
    # the old independent guide-count gate is already satisfied.
    kpi_ids = [int(match[1]) for line in sections['kpis'].splitlines()
               if (match := re.match(r'^\|\s*(\d+)\s*\|', line))]
    sections['kpis'] += '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(
        f'#### دليل تقييم المؤشر رقم {i}: اختبار القياس\n\n'
        '| الخطوة | الإجراء | النظام/الأداة | المسؤول | المخرج |\n'
        '|---|---|---|---|---|\n'
        '| 1 | جمع دليل القياس وفحصه | سجل القياس | مالك القياس | نتيجة موثقة |'
        for i in kpi_ids)
    return sections


def _legacy_deficient_sections():
    import re
    sections = _contract_sections()
    sections['vision'] = _main_table_count(sections['vision'], 7)
    sections['kpis'] = _main_table_count(sections['kpis'], 8)
    sections['kpis'] = re.sub(
        r'\n\n#### دليل تقييم المؤشر رقم (\d+):.*?(?=\n\n####|\Z)',
        lambda match: match[0] if int(match[1]) <= 8 else '',
        sections['kpis'], flags=re.S)
    sections['pillars'] = '## الركائز الاستراتيجية\n\n' + '\n\n'.join(
        f'### الركيزة {pillar}: برنامج الحماية {pillar}\n\n'
        '| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'
        + '\n'.join(f'| {row} | مبادرة حماية {pillar}-{row} | '
                    'تقييم الخدمات الحرجة وتوثيق نطاق الضبط واختبار أدلة التنفيذ | '
                    f'سجل تحقق معتمد {pillar}-{row} |' for row in range(1, 4))
        for pillar in range(1, 5))
    sections['roadmap'] = ('## خارطة الطريق التنفيذية\n\n'
        '| # | النشاط | المسؤول | الإطار الزمني | المخرج |\n|---|---|---|---|---|\n'
        + '\n'.join(f'| {row} | اختبار ضوابط الخدمة {row} | مالك الخدمة | '
                    f'الشهر {row} | سجل اختبار الخدمة {row} |' for row in range(1, 13)))
    return sections


def _run_contract_synth(application, key, sections, context, *, omit_mode=False):
    import inspect
    function = getattr(application, {
        'vision': 'synthesize_objectives_depth', 'pillars': 'synthesize_pillars_depth',
        'roadmap': 'synthesize_roadmap_depth', 'kpis': 'synthesize_kpi_depth',
    }[key])
    kwargs = {'domain': context['domain'], 'fw_short': 'NCA ECC, NCA DCC, NCA CCC'}
    if not omit_mode:
        kwargs['generation_mode'] = context['generation_mode']
    # This lets the same final tests expose the old no-op defect on the exact
    # pre-fix source, whose synthesizer signatures lacked request context.
    if 'request_context' in inspect.signature(function).parameters:
        kwargs['request_context'] = context
    return function(sections, context['language'], **kwargs)


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
def test_active_synthesis_rejects_legacy_counts_or_missing_columns(
        contract_application, monkeypatch, key):
    import copy
    application = contract_application
    sections = _legacy_deficient_sections()
    before = copy.deepcopy(sections)
    assert application.count_valid_objective_rows(sections['vision']) == 7
    assert application.count_substantive_kpis(sections['kpis']) == 8
    assert application._count_substantive_roadmap_rows(sections['roadmap']) == 12
    assert application._count_substantive_pillars(sections['pillars']) == 4
    context = _contract_context()
    calls = []

    def capture(**kwargs):
        calls.append(kwargs)
        raise _PromptBoundaryReached()

    monkeypatch.setattr(application, 'ai_repair_strategy_section', capture)
    with pytest.raises(_PromptBoundaryReached):
        _run_contract_synth(application, key, sections, context)
    assert len(calls) == 1 and calls[0]['section_key'] == key
    assert calls[0]['request_context']['requested_frameworks'] == _CONTRACT_FRAMEWORKS
    assert sections == before


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
def test_active_synthesis_complete_canonical_rows_are_noop(
        contract_application, key):
    import copy
    sections = _contract_sections()
    before = copy.deepcopy(sections)
    _run_contract_synth(contract_application, key, sections, _contract_context())
    assert sections == before


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'}, {'generation_mode': 'assurance'},
    {'doc_subtype': 'board'}, {'document_type': 'policy'},
    {'domain': 'Data Management'}, {'language': 'en'},
    {'requested_frameworks': []}, {'requested_frameworks': ['nca_ecc', 'nca_dcc']},
], ids=['drafting', 'assurance', 'board', 'policy', 'data', 'english', 'empty', 'ecc-dcc'])
def test_synthesis_preserves_existing_other_context_noop(
        contract_application, key, changes):
    import copy
    sections = _legacy_deficient_sections()
    before = copy.deepcopy(sections)
    _run_contract_synth(contract_application, key, sections, _contract_context(**changes))
    assert sections == before


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
def test_direct_synthesis_default_stays_drafting(contract_application, key):
    import copy
    sections = _legacy_deficient_sections()
    before = copy.deepcopy(sections)
    context = _contract_context()
    context.pop('generation_mode')
    _run_contract_synth(contract_application, key, sections, context, omit_mode=True)
    assert sections == before


@pytest.mark.parametrize('changes', [
    {}, {'requested_frameworks': []}, {'generation_mode': 'drafting', 'document_type': 'policy'},
], ids=['consulting', 'explicit-empty-snapshot', 'other-document-and-mode'])
def test_final_synthesis_forwards_original_request_context(
        contract_application, monkeypatch, changes):
    application = contract_application
    context = _contract_context(**changes)
    captured = {}
    names = ('synthesize_objectives_depth', 'synthesize_pillars_depth',
             'synthesize_roadmap_depth', 'synthesize_kpi_depth')
    for name in names:
        def capture(*args, _name=name, **kwargs):
            captured[_name] = kwargs
            return {}
        monkeypatch.setattr(application, name, capture)
    for name in ('synthesize_gaps_depth', 'synthesize_environment_context',
                 'synthesize_confidence_depth'):
        monkeypatch.setattr(application, name, lambda *args, **kwargs: {})
    application._apply_final_synthesis_pass(
        _contract_sections(), 'ar', 'Cyber Security', 'NCA ECC, NCA DCC, NCA CCC',
        ctx=context)
    assert set(captured) == set(names)
    for kwargs in captured.values():
        assert kwargs.get('request_context') is context
        assert kwargs['generation_mode'] == context['generation_mode']


@pytest.mark.parametrize('mode', ['consulting', 'drafting'])
def test_targeted_objective_prompt_cannot_restore_the_legacy_row_cap(
        contract_application, monkeypatch, mode):
    from release_engine_v3.document_quality_spec import REQUIRED_SO_FAMILIES
    application = contract_application
    context = _contract_context(generation_mode=mode)
    captured = []

    def capture(prompt, *args, **kwargs):
        captured.append(prompt)
        raise _PromptBoundaryReached()

    monkeypatch.setattr(application, 'generate_ai_content', capture)
    with pytest.raises(_PromptBoundaryReached):
        application._targeted_section_repair(
            _contract_sections(), ['strategic_objectives_row_schema_violation'],
            'technical', 'ar', 'Cyber Security', 'NCA ECC, NCA DCC, NCA CCC',
            'جهة اختبار العقد', 'Confirmed planning envelope', 'developing',
            generation_mode=mode, request_context=context)
    assert len(captured) == 1
    prompt = captured[0]
    if mode == 'consulting':
        assert '8 بالضبط' in prompt
        assert all(family in prompt for family in REQUIRED_SO_FAMILIES)
        assert '5 إلى 7' not in prompt and '5-7' not in prompt
    else:
        assert '5 إلى 7' in prompt


@pytest.mark.parametrize('selection', [
    ['nca_ecc', 'nca_dcc', 'nca_ccc'],
    ('NCA ECC', 'NCA DCC', 'NCA CCC'),
    'NCA ECC, NCA DCC, NCA CCC',
    ['NCA Cloud Cybersecurity Controls (CCC)'],
])
def test_shared_contract_respects_original_framework_identity(selection):
    import copy
    from release_engine_v3.pr146_provider_contract import provider_contract_enabled
    context = _contract_context(requested_frameworks=selection)
    before = copy.deepcopy(context)
    assert provider_contract_enabled('Cyber Security', 'ar', ['NCA ECC'], context)
    assert context == before
    context['requested_frameworks'] = []
    assert not provider_contract_enabled('cyber', 'ar', selection, context)
    context.pop('requested_frameworks')
    context['payload'] = {'requested_frameworks': []}
    assert not provider_contract_enabled('cyber', 'ar', selection, context)


def test_shared_contract_does_not_introduce_a_mode_default():
    from release_engine_v3.pr146_provider_contract import provider_contract_enabled
    context = _contract_context()
    context.pop('generation_mode')
    assert not provider_contract_enabled('cyber', 'ar', _CONTRACT_FRAMEWORKS, context)


def test_shared_objective_contract_uses_existing_dqs_limits_and_families():
    from release_engine_v3.document_quality_spec import (
        MAX_SO_OBJECTIVES, REQUIRED_SO_FAMILIES, REQUIRED_PILLAR_TITLES,
        MIN_PILLAR_INITIATIVES, MAX_PILLAR_INITIATIVES, MAX_ROADMAP_ROWS,
    )
    from release_engine_v3.pr146_provider_contract import provider_section_contract
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS
    assert PROVIDER_SECTION_MIN_ROWS['vision'] == MAX_SO_OBJECTIVES == len(REQUIRED_SO_FAMILIES) == 8
    prompt = provider_section_contract('vision')
    assert '8 بالضبط' in prompt
    assert all(prompt.count(f'({family})') == 1 for family in REQUIRED_SO_FAMILIES)
    assert '12 صفوف مبادرات إجمالاً' in provider_section_contract('pillars')
    assert 'وليس عدد الركائز' in provider_section_contract('pillars')
    assert all(title in provider_section_contract('pillars') for title in REQUIRED_PILLAR_TITLES)
    assert f'{MIN_PILLAR_INITIATIVES} إلى {MAX_PILLAR_INITIATIVES}' in provider_section_contract('pillars')
    assert f'12–{MAX_ROADMAP_ROWS}' in provider_section_contract('roadmap')
    assert '#### دليل تنفيذ الفجوة رقم N:' in provider_section_contract('gaps')
    assert 'بحد أدنى 4 خطوات' in provider_section_contract('gaps')
    assert '#### دليل تقييم المؤشر رقم N:' in provider_section_contract('kpis')
    assert 'بحد أدنى 4 خطوات' in provider_section_contract('kpis')


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
def test_shared_sufficiency_uses_actual_compiler_schema_without_source_changes(key):
    import copy
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    complete = _contract_sections()
    deficient = _legacy_deficient_sections()
    before = copy.deepcopy((complete, deficient))
    assert section_meets_provider_contract(key, complete[key])
    assert not section_meets_provider_contract(key, deficient[key])
    assert (complete, deficient) == before


@pytest.mark.parametrize('mutation', ['duplicate-family', 'missing-family', 'ninth-objective'])
def test_shared_sufficiency_keeps_dqs_objective_blockers(mutation):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    source = _contract_sections()['vision']
    lines = source.splitlines()
    row_indices = [i for i, line in enumerate(lines) if line.startswith('| ') and line[2:3].isdigit()]
    if mutation == 'ninth-objective':
        lines.append(lines[row_indices[0]].replace('| 1 |', '| 9 |', 1))
    else:
        target = row_indices[5]  # accepted fixture's awareness/training objective
        cells = lines[target].split('|')
        cells[2] = (lines[row_indices[0]].split('|')[2] if mutation == 'duplicate-family'
                    else ' تنفيذ برنامج تشغيلي عام للخدمات ')
        if mutation == 'missing-family':
            cells[3] = ' 95% من الخدمات الحرجة ضمن نطاق الاختبار '
            cells[4] = ' توثيق النطاق التشغيلي الخاص بالجهة واعتماد دليل تنفيذه '
        lines[target] = '|'.join(cells)
    changed = '\n'.join(lines)
    assert not section_meets_provider_contract('vision', changed)


@pytest.mark.parametrize('mutation', ['missing-title', 'weak-description', 'too-many-per-pillar'])
def test_shared_sufficiency_keeps_existing_pillar_quality_bounds(mutation):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.document_quality_spec import REQUIRED_PILLAR_TITLES
    source = _contract_sections()['pillars']
    if mutation == 'missing-title':
        changed = source.replace(REQUIRED_PILLAR_TITLES[0], 'برنامج تشغيلي عام')
    else:
        lines = source.splitlines()
        # Main pillar data rows start with initiative text, without a fake #.
        row = next(i for i, line in enumerate(lines)
                   if line.startswith('| ') and 'غيم-73' in line)
        if mutation == 'weak-description':
            cells = lines[row].split('|')
            cells[2] = ' تحسين الخدمات '
            lines[row] = '|'.join(cells)
        else:
            lines[row:row] = [lines[row]] * 3
        changed = '\n'.join(lines)
    assert not section_meets_provider_contract('pillars', changed)


def test_shared_sufficiency_preserves_dqs_roadmap_maximum():
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source = _contract_sections()['roadmap']
    _, rows, errors = _canonicalize_provider_tables(source, 'roadmap', lang='ar')
    assert not errors and len(rows) == 12
    original_row = next(line for line in source.splitlines()
                        if line.startswith('| ') and 'غيم-73' in line)
    assert not section_meets_provider_contract('roadmap', source + '\n' + '\n'.join([original_row] * 3))


def test_shared_sufficiency_keeps_roadmap_capability_coverage():
    from release_engine_v3.pr146_provider_contract import (
        provider_section_contract, section_meets_provider_contract,
    )
    from release_engine_v3.rel32_registries import resolve_roadmap_families
    source = ('## خارطة الطريق التنفيذية\n\n' + _CONTRACT_HEADERS['roadmap']
              + '\n|---|---|---|---|---|---|\n'
              + '\n'.join(f'| التأسيس | 0–6 أشهر | مراجعة صلاحيات IAM {i} | '
                          f'مدير الهوية | سجل اختبار MFA {i} | NCA ECC |'
                          for i in range(1, 13)))
    assert not section_meets_provider_contract('roadmap', source)
    assert all(f'({family})' in provider_section_contract('roadmap')
               for family in resolve_roadmap_families('cyber'))


@pytest.mark.parametrize('mutation', ['duplicate-metric', 'generic-formula', 'missing-denominator'])
def test_shared_sufficiency_keeps_kpi_semantic_guards(mutation):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    lines = _contract_sections()['kpis'].splitlines()
    row_indices = [i for i, line in enumerate(lines)
                   if line.startswith('| ') and line[2:3].isdigit()][:12]
    if mutation == 'duplicate-metric':
        cells = lines[row_indices[1]].split('|')
        cells[2] = lines[row_indices[0]].split('|')[2]
    else:
        cells = lines[row_indices[0]].split('|')
        cells[5] = (' (عدد العناصر المطابقة / إجمالي العناصر) × 100 ' if mutation == 'generic-formula'
                    else ' عدد الأدلة المعتمدة ')
    lines[row_indices[1] if mutation == 'duplicate-metric' else row_indices[0]] = '|'.join(cells)
    assert not section_meets_provider_contract('kpis', '\n'.join(lines))


@pytest.fixture
def source_trace_scope_artifact():
    from release_engine_v3.contracts import FinalDocumentArtifact, ExportManifest
    from release_engine_v3.pr146_source_traceability import (
        REFERENCE_KEY, REFERENCE_REQUIRED_KEY,
        create_source_traceability_reference, bind_source_traceability_reference,
    )
    from tests.fixtures.pr146_provider_strategy import provider_sections, SELECTED_FRAMEWORKS
    sections = provider_sections()
    reference = create_source_traceability_reference(
        sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting',
        requested_frameworks=SELECTED_FRAMEWORKS)
    bound = bind_source_traceability_reference(reference, sections)
    return FinalDocumentArtifact(
        artifact_id='dqs-source-scope', strategy_id='dqs-source-scope',
        domain='cyber', language='ar', document_type='strategy', strategy_type='technical',
        selected_frameworks=list(SELECTED_FRAMEWORKS), canonical_sections={},
        quality_repairs=[], quality_results={REFERENCE_KEY: bound, REFERENCE_REQUIRED_KEY: True},
        frozen=True, canonical_hash='dqs-source-scope', render_tree_hash='',
        export_manifest=ExportManifest(), blocking_errors=[],
        release_ready_final_passed=True, legacy_sections=sections)


def _dqs_source_scope_report(artifact, *, visible=False):
    from release_engine_v3.document_quality_spec import evaluate_document_quality
    sections = (artifact['sections'] if isinstance(artifact, dict)
                else artifact.legacy_sections)
    text = '\n\n'.join(sections.values()) if visible else ''
    return evaluate_document_quality(
        canonical_artifact=artifact, domain='cyber',
        extracted_preview_text=text, extracted_docx_text=text, extracted_pdf_text=text)


@pytest.mark.parametrize('as_dict', [False, True])
def test_source_trace_dqs_accepts_matching_independent_artifact_scope(
        source_trace_scope_artifact, as_dict):
    import copy
    artifact = source_trace_scope_artifact
    if as_dict:
        artifact = dict(artifact.to_dict(), sections=artifact.legacy_sections)
    before = copy.deepcopy(artifact)
    report = _dqs_source_scope_report(artifact, visible=True)
    assert report['section_results']['traceability']['passed'], report['blocking_errors']
    assert not [error for error in report['blocking_errors']
                if 'provider_source_traceability:' in error]
    assert artifact == before


@pytest.mark.parametrize('field,value,error_key', [
    ('domain', 'dt', 'domain'),
    ('language', 'en', 'lang'),
    ('document_type', 'policy', 'document_type'),
    ('strategy_type', 'board', 'doc_subtype'),
    ('selected_frameworks', [], 'frameworks'),
    ('selected_frameworks', ['NCA ECC', 'NCA DCC'], 'frameworks'),
    ('language', None, 'lang'),
    ('selected_frameworks', None, 'frameworks'),
])
@pytest.mark.parametrize('as_dict', [False, True])
def test_source_trace_dqs_refuses_foreign_or_missing_independent_artifact_scope(
        source_trace_scope_artifact, field, value, error_key, as_dict):
    import copy
    artifact = source_trace_scope_artifact
    if as_dict:
        artifact = dict(artifact.to_dict(), sections=artifact.legacy_sections)
        artifact[field] = value
    else:
        setattr(artifact, field, value)
    before = copy.deepcopy(artifact)
    report = _dqs_source_scope_report(artifact, visible=True)
    assert not report['passed']
    assert not report['section_results']['traceability']['passed']
    assert f'provider_source_traceability:scope_mismatch:{error_key}' in report['blocking_errors']
    for route in ('preview', 'docx', 'pdf'):
        assert any('provider_source_traceability:' in error
                   for error in report['route_evidence'][route]['blocking_errors'])
    assert artifact == before


def test_source_trace_dqs_missing_required_reference_stays_fail_closed(source_trace_scope_artifact):
    import copy
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY
    artifact = source_trace_scope_artifact
    artifact.quality_results.pop(REFERENCE_KEY)
    before = copy.deepcopy(artifact)
    report = _dqs_source_scope_report(artifact, visible=True)
    assert not report['passed']
    assert not report['section_results']['traceability']['passed']
    assert any('provider_source_traceability:' in error for error in report['blocking_errors'])
    assert artifact == before


def test_source_trace_dqs_trusted_explicit_compiler_reference_stays_supported(source_trace_scope_artifact):
    import copy
    from release_engine_v3.document_quality_spec import evaluate_document_quality
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY
    artifact = source_trace_scope_artifact
    reference = artifact.quality_results[REFERENCE_KEY]
    before = copy.deepcopy((artifact.legacy_sections, reference))
    report = evaluate_document_quality(
        legacy_sections=artifact.legacy_sections, domain='cyber',
        source_traceability_reference=reference)
    assert report['section_results']['traceability']['passed'], report['blocking_errors']
    assert (artifact.legacy_sections, reference) == before


def test_source_trace_dqs_no_reference_preserves_legacy_artifact_behavior(source_trace_scope_artifact):
    from release_engine_v3.document_quality_spec import evaluate_document_quality
    artifact = source_trace_scope_artifact
    artifact.quality_results = {}
    artifact.language = 'en'
    artifact.strategy_type = 'board'
    artifact.selected_frameworks = []
    report = _dqs_source_scope_report(artifact)
    expected = evaluate_document_quality(legacy_sections=artifact.legacy_sections, domain='cyber')
    assert report == expected


@pytest.fixture
def structural_application(monkeypatch, tmp_path):
    """Keep the real repair adapter; mock only provider/account operations."""
    import socket
    def forbidden(*args, **kwargs):
        raise AssertionError('Structural tests must not use a provider or network')
    monkeypatch.setattr(socket, 'create_connection', forbidden)
    monkeypatch.setattr(socket.socket, 'connect', forbidden)
    for key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY',
                'GROQ_API_KEY', 'GEMINI_API_KEY', 'DEEPSEEK_API_KEY'):
        monkeypatch.setenv(key, '')
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('ADMIN_PASSWORD', 'test-admin-password')
    monkeypatch.setenv('SECRET_KEY', 'test-secret-key')
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'structural.db'))
    import app as application
    monkeypatch.setattr(application, 'generate_ai_content', forbidden)
    return application


def _structural_sections():
    from tests.fixtures.pr146_provider_strategy import provider_sections
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    sections = provider_sections()
    _, rows, errors = _canonicalize_provider_tables(
        sections['kpis'], 'kpi_main', lang='ar', preserve_row_numbers=True)
    assert not errors and len(rows) >= 10
    guides = []
    for _, row in rows:
        number, name = row['row_num'], row['indicator']
        guides.append(
            f'#### دليل تقييم المؤشر رقم {number}: {name}\n\n'
            '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n'
            '|---|---|---|---|---|\n'
            + '\n'.join(f'| {step} | تحقق القياس {number}-{step} | سجل الخدمة | '
                        f'مالك القياس | دليل {number}-{step} |' for step in range(1, 5))
            + '\n\n**الصيغة:** ' + row['formula'])
    sections['kpis'] += '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(guides)
    return sections


def _structural_deficient_source(key):
    import re
    sections = _structural_sections()
    complete = sections[key]
    if key == 'pillars':
        lines = complete.splitlines()
        first_data = next(i for i, line in enumerate(lines)
                          if line.startswith('| ') and '---' not in line
                          and 'المبادرة | الوصف' not in line)
        del lines[first_data]
        sections[key] = '\n'.join(lines)
    else:
        removed_ids = r'(?:10|11|12)' if key == 'kpis' else '10'
        sections[key] = re.sub(r'^\|\s*' + removed_ids + r'\s*\|[^\n]*\n?',
                               '', complete, flags=re.M)
        if key == 'gaps':
            sections[key] = re.sub(r'^#### دليل تطبيق الفجوة 10:.*\Z', '', sections[key],
                                   flags=re.M | re.S)
    return sections, complete


def _run_structural_repair(application, sections, key, context):
    return application._pr146_repair_structural_provider_section(
        sections, key, context['language'], context,
        validation_error='existing structural section is incomplete')


def _structural_api_prompt(application, monkeypatch, context, key='pillars'):
    """Reach the real API structural caller after parsing the initial response."""
    import re
    sections = _structural_sections()
    sections[key] = sections[key].replace(
        _CONTRACT_HEADERS[key], '| أعمدة غير مكتملة | القيمة |', 1)
    order = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis', 'confidence')
    seed = '\n\n[SECTION]\n\n'.join(
        re.sub(r'^##\s*', f'## {number}. ', sections[name], count=1)
        for number, name in enumerate(order, 1))
    captured = []
    headings = {'pillars': 'الركائز الاستراتيجية', 'kpis': 'مؤشرات الأداء الرئيسية'}
    def provider(prompt, language='en', **kwargs):
        if not captured:
            captured.append(('initial', prompt))
            return seed
        if headings[key] in prompt:
            captured.append((key, prompt))
            raise _PromptBoundaryReached()
        # On the baseline, another canonical section can be falsely classified
        # by the legacy structural validator before the requested target.
        for other in ('pillars', 'kpis', 'gaps', 'confidence'):
            title = application._AI_REPAIR_SECTION_HEADINGS[other]['ar'].split('. ', 1)[-1]
            if title in prompt:
                captured.append((other, prompt))
                return sections[other]
        raise AssertionError('Unexpected provider call before structural target')
    monkeypatch.setattr(application, 'generate_ai_content', provider)
    monkeypatch.setattr(application, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(application, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(application, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(application, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(application, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(application, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with application.app.test_request_context('/api/generate-strategy', method='POST', json=context):
        from flask import session
        session['user_id'] = 146
        with pytest.raises(_PromptBoundaryReached):
            application.api_generate_strategy()
    return captured[-1][1], captured[1:]


@pytest.mark.parametrize('key', ['pillars', 'kpis'])
@pytest.mark.parametrize('omit_mode', [False, True], ids=['explicit', 'resolved-api-default'])
def test_structural_api_repair_uses_shared_contract(
        structural_application, monkeypatch, key, omit_mode):
    context = _contract_context()
    if omit_mode:
        context.pop('generation_mode')
    prompt, calls = _structural_api_prompt(structural_application, monkeypatch, context, key)
    assert _CONTRACT_HEADERS[key] in prompt
    assert 'صفان حقيقيان على الأقل' not in prompt
    assert '<existing_section>' in prompt and '</existing_section>' in prompt
    assert len([item for item in calls if item[0] == key]) == 1


@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'},
    {'requested_frameworks': [], 'frameworks': list(_CONTRACT_FRAMEWORKS)},
])
def test_structural_api_out_of_scope_keeps_legacy_prompt(
        structural_application, monkeypatch, changes):
    prompt, _ = _structural_api_prompt(
        structural_application, monkeypatch, _contract_context(**changes))
    assert '| # | المبادرة | الوصف | المخرج المتوقع |' in prompt
    assert 'صفان حقيقيان على الأقل' in prompt
    assert 'العقد البنيوي للقسم' not in prompt


@pytest.mark.parametrize('key', ['pillars', 'gaps', 'kpis'])
def test_structural_canonical_source_is_noop(structural_application, key):
    import copy
    sections = _structural_sections()
    before = copy.deepcopy(sections)
    assert _run_structural_repair(structural_application, sections, key, _contract_context()) is False
    assert sections == before


@pytest.mark.parametrize('key', ['pillars', 'gaps', 'kpis'])
def test_structural_repair_accepts_one_source_preserving_completion(
        structural_application, monkeypatch, key):
    import copy
    sections, complete = _structural_deficient_source(key)
    before, calls = copy.deepcopy(sections), []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or complete)
    assert _run_structural_repair(structural_application, sections, key, _contract_context()) is True
    assert len(calls) == 1 and sections[key] == complete
    assert {k: v for k, v in sections.items() if k != key} == {
        k: v for k, v in before.items() if k != key}


@pytest.mark.parametrize('key', ['pillars', 'gaps', 'kpis'])
@pytest.mark.parametrize('mutation', ['invalid-long-content', 'changed-source-row'])
def test_structural_repair_refuses_invalid_or_changed_source(
        structural_application, monkeypatch, key, mutation):
    import copy
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_SCHEMAS, _canonicalize_provider_tables
    sections, candidate = _structural_deficient_source(key)
    before = copy.deepcopy(sections)
    if mutation == 'invalid-long-content':
        candidate = '## قسم غير مكتمل\n\n' + 'استجابة طويلة بلا جداول صالحة. ' * 20
    else:
        _, rows, _ = _canonicalize_provider_tables(
            sections[key], PROVIDER_SECTION_SCHEMAS[key], lang='ar')
        value = rows[0][1][{'pillars': 'initiative', 'gaps': 'description', 'kpis': 'owner'}[key]]
        candidate = candidate.replace(value, value + ' بديل غير معتمد', 1)
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, key, _contract_context())
    assert len(calls) == 1 and sections == before


@pytest.mark.parametrize('mutation', ['accepted-guide', 'partial-action', 'wrong-association'])
def test_structural_kpi_repair_preserves_valid_guides_and_partial_actions(
        structural_application, monkeypatch, mutation):
    import copy
    sections, candidate = _structural_deficient_source('kpis')
    sections['kpis'] = sections['kpis'].replace(
        '| 4 | تحقق القياس 1-4 | سجل الخدمة | مالك القياس | دليل 1-4 |',
        '| 4 | تحقق القياس 1-4 | سجل الخدمة | — | دليل 1-4 |')
    before = copy.deepcopy(sections)
    if mutation == 'accepted-guide':
        candidate = candidate.replace('تحقق القياس 2-1', 'إجراء بديل للمؤشر الثاني')
    elif mutation == 'partial-action':
        candidate = candidate.replace('تحقق القياس 1-4', 'إجراء بديل للمؤشر الأول')
    else:
        candidate = candidate.replace('دليل تقييم المؤشر رقم 2:', 'دليل تقييم المؤشر رقم 22:')
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert sections == before


def test_structural_kpi_repair_completes_incomplete_guide_without_changing_valid_guide(
        structural_application, monkeypatch):
    sections, complete = _structural_deficient_source('kpis')
    sections['kpis'] = sections['kpis'].replace(
        '| 4 | تحقق القياس 1-4 | سجل الخدمة | مالك القياس | دليل 1-4 |',
        '| 4 | تحقق القياس 1-4 | سجل الخدمة | — | دليل 1-4 |')
    valid_guide = sections['kpis'].split('#### دليل تقييم المؤشر رقم 2:', 1)[1].split(
        '#### دليل تقييم المؤشر رقم 3:', 1)[0]
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: complete)
    assert _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert sections['kpis'] == complete and valid_guide in sections['kpis']


def test_structural_gap_repair_keeps_original_guide_associations(
        structural_application, monkeypatch):
    import copy
    sections, candidate = _structural_deficient_source('gaps')
    before = copy.deepcopy(sections)
    candidate = candidate.replace('دليل تطبيق الفجوة 1:', 'دليل تطبيق الفجوة 11:', 1)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, 'gaps', _contract_context())
    assert sections == before


@pytest.mark.parametrize('key', ['gaps', 'kpis'])
@pytest.mark.parametrize('guide_state', ['missing', 'incomplete'])
def test_structural_repair_keeps_unique_main_ids_without_valid_guides(
        structural_application, monkeypatch, key, guide_state):
    import copy
    import re
    sections, candidate = _structural_deficient_source(key)
    label = 'دليل تطبيق الفجوة' if key == 'gaps' else 'دليل تقييم المؤشر رقم'
    pattern = r'^#### ' + label + r' 1:[^\n]*(?:\n.*?)(?=^####|\Z)'
    def replace_guide(match):
        return '' if guide_state == 'missing' else match[0].splitlines()[0] + '\n\nدليل غير مكتمل.\n\n'
    sections[key] = re.sub(pattern, replace_guide, sections[key], count=1, flags=re.M | re.S)
    before = copy.deepcopy(sections)
    candidate = re.sub(r'^(\|\s*)1(\s*\|)', r'\g<1>21\2', candidate, count=1, flags=re.M)
    candidate = candidate.replace(label + ' 1:', label + ' 21:', 1)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, key, _contract_context())
    assert sections == before


@pytest.mark.parametrize('key', ['gaps', 'kpis'])
@pytest.mark.parametrize('identity_state', ['malformed', 'duplicate', 'nondecimal'])
def test_structural_repair_can_correct_unaccepted_main_ids(
        structural_application, monkeypatch, key, identity_state):
    import re
    sections, candidate = _structural_deficient_source(key)
    if identity_state != 'duplicate':
        invalid_id = '²' if identity_state == 'nondecimal' else 'invalid'
        sections[key] = re.sub(r'^(\|\s*)1(\s*\|)', r'\g<1>' + invalid_id + r'\2',
                               sections[key], count=1, flags=re.M)
    else:
        sections[key] = re.sub(r'^(\|\s*)2(\s*\|)', r'\g<1>1\2',
                               sections[key], count=1, flags=re.M)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    assert _run_structural_repair(structural_application, sections, key, _contract_context())
    assert sections[key] == candidate


def test_structural_repair_retains_target_in_coverage_boundary(
        structural_application, monkeypatch):
    """Exercise the documented triple-return boundary, not a live CCC diagnosis.

    The current CCC classifier is global. A section-specific triple supplied
    at this interface must still not be collapsed into a framework/family pair.
    """
    import copy
    sections, candidate = _structural_deficient_source('pillars')
    qualifier = 'إثبات مستقل لإدارة هوية السحابة في الركائز.'
    sections['pillars'] += '\n\n' + qualifier
    before = copy.deepcopy(sections)
    def coverage(payload, *args, **kwargs):
        missing = [('CCC', 'cloud_iam', 'environment')]
        if qualifier not in payload['pillars']:
            missing.append(('CCC', 'cloud_iam', 'pillars'))
        return missing
    monkeypatch.setattr(structural_application, '_compute_missing_selected_framework_coverage', coverage)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, 'pillars', _contract_context())
    assert sections == before


def test_structural_kpi_repair_can_complete_malformed_step_id(
        structural_application, monkeypatch):
    sections, candidate = _structural_deficient_source('kpis')
    sections['kpis'] = sections['kpis'].replace(
        '| 4 | تحقق القياس 1-4 |', '| ² | تحقق القياس 1-4 |')
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)
    assert _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert sections['kpis'] == candidate
