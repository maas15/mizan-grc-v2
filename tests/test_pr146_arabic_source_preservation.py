"""Offline regressions for source words passing through the actual Arabic gates."""

from __future__ import annotations

import json
import secrets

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
    monkeypatch.setenv('ADMIN_PASSWORD', secrets.token_urlsafe(32))
    monkeypatch.setenv('SECRET_KEY', secrets.token_urlsafe(32))
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'contract.db'))
    import app as application
    import requests
    monkeypatch.setattr(requests.sessions.Session, 'request', forbidden)
    monkeypatch.setattr(application, 'generate_ai_content', forbidden)
    monkeypatch.setattr(application, 'ai_repair_strategy_section', forbidden)
    return application


def test_partial_strategy_is_routed_by_title_and_keeps_its_gap_table(contract_application):
    parse = contract_application._pr146_split_arabic_provider_sections
    body = ('\n### الفجوات المحددة:\n\n'
            '| # | الفجوة | المسؤول |\n|---|---|---|\n'
            '| 1 | الدليل الأول  ضمن النطاق | فريق الجودة |')
    initial = ('# استراتيجية المنظمة\n\n'
               '## 1. الرؤية والأهداف الاستراتيجية\nرؤية المصدر\n[SECTION]\n'
               '## 2. الركائز الاستراتيجية\nركائز المصدر\n[SECTION]\n'
               '## 3. تحليل الفجوات\n' + body)
    sections = parse(initial)
    assert set(sections) == {'vision', 'pillars', 'gaps'}
    assert sections['gaps'] == '## 4. تحليل الفجوات\n' + body
    assert parse(sections['gaps']) == {'gaps': sections['gaps']}


def test_cover_first_provider_vision_keeps_its_actual_objectives(contract_application):
    parse = contract_application._pr146_split_arabic_provider_sections
    vision = _structural_sections()['vision'].split('\n', 1)[1].lstrip()
    narrative = '**الرؤية الاستراتيجية:**\n' + vision.replace(
        '| # | الهدف الاستراتيجي', '### الأهداف الاستراتيجية\n\n| # | الهدف الاستراتيجي', 1)
    rest = '[SECTION]\n## 2. الركائز الاستراتيجية\nمحتوى الركائز'
    cover = '# استراتيجية الأمن السيبراني\n\n| العنوان | القيمة |\n|---|---|\n| النوع | استراتيجية |\n\n'
    result = parse(cover + narrative + '\n' + rest)
    assert result['vision'] == '## 1. الرؤية والأهداف الاستراتيجية\n' + narrative + '\n'
    assert 'العنوان | القيمة' not in result['vision']
    assert result['pillars'].endswith('محتوى الركائز')
    for unsupported in (
        cover + '**الرؤية الاستراتيجية:**\nمقدمة عامة فقط\n' + rest,
        cover + '## 1. ملحق مستقل\n' + narrative + '\n' + rest,
        cover + narrative + '\n## 2. عنوان مجهول\nبيانات أخرى\n' + rest,
    ):
        assert 'vision' not in parse(unsupported)


def test_shifted_titles_keep_body_across_subheadings_and_prose(contract_application):
    parse = contract_application._pr146_split_arabic_provider_sections
    source = ('### تحليل الفجوات\nذكر البيئة التنظيمية في مقدمة الوثيقة.\n'
              '## ٤. خارطة التنفيذ\n### مؤشرات الأداء\nنص مملوك للخارطة.\n'
              '## ٥. مؤشرات الأداء الرئيسية\nنص مملوك للمؤشرات.\n'
              '٦. تقييم الجاهزية والمخاطر\nنص مملوك للثقة.\n'
              '## 3. عنوان غير معروف\nلا ينتمي لأي قسم.\n'
              '[SECTION]\nالسياق التنظيمي والبيئة التنظيمية\nنص مملوك للبيئة.')
    assert parse(source) == {
        'roadmap': '## 5. خارطة الطريق التنفيذية\n### مؤشرات الأداء\nنص مملوك للخارطة.\n',
        'kpis': '## 6. مؤشرات الأداء الرئيسية\nنص مملوك للمؤشرات.\n',
        'confidence': '## 7. تقييم الثقة والمخاطر\nنص مملوك للثقة.\n',
        'environment': '## 3. البيئة التنظيمية والتهديدات\nنص مملوك للبيئة.',
    }


def test_repeated_chunks_and_heading_only_families(contract_application):
    parse = contract_application._pr146_split_arabic_provider_sections
    source = ('## 3. تحليل الفجوات\nسطر من الجدول الأول.\n'
              '[SECTION]\n## 4. تحليل الفجوات\nسطر من الجدول الثاني.\n'
              '## 5. خارطة التنفيذ\n\n')
    assert parse(source) == {
        'gaps': '## 4. تحليل الفجوات\nسطر من الجدول الأول.\n\nسطر من الجدول الثاني.\n',
    }


def test_heading_change_preserves_line_endings_and_trailing_table_whitespace(contract_application):
    body = '\r\n\r\n| 1 | نتيجة  مطابقة |  \r\n'
    parse = contract_application._pr146_split_arabic_provider_sections
    assert parse('## ٣. تحليل الفجوات' + body) == {'gaps': '## 4. تحليل الفجوات' + body}


@pytest.mark.parametrize('changes,first_missing', [
    ({}, 'environment'),
    ({'generation_mode': 'drafting'}, 'gaps'),
    ({'doc_subtype': 'board'}, 'gaps'),
])
def test_generation_repairs_first_missing_semantic_family_only_in_scope(
        structural_application, monkeypatch, capsys, changes, first_missing):
    from flask import session

    application = structural_application
    source = '# عنوان الوثيقة\n\n' + '\n\n[SECTION]\n\n'.join(
        heading + '\n\n' + ('بيانات مميزة من المصدر. ' * 15)
        for heading in ('## 1. الرؤية والأهداف الاستراتيجية', '## 2. الركائز الاستراتيجية',
                        '## 3. تحليل الفجوات'))
    if not changes:
        chunks = source.split('\n\n[SECTION]\n\n')
        chunks[1] = _structural_sections()['pillars']
        source = '\n\n[SECTION]\n\n'.join(chunks)
    calls = []

    def offline_response(prompt, language='ar', **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            return source
        raise _PromptBoundaryReached()

    monkeypatch.setattr(application, 'generate_ai_content', offline_response)
    monkeypatch.setattr(application, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(application, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(application, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(application, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(application, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(application, 'get_ai_provider', lambda *a, **k: 'offline')
    with application.app.test_request_context(
            '/api/generate-strategy', method='POST', json=_contract_context(**changes)):
        session['user_id'] = 146
        with pytest.raises(_PromptBoundaryReached):
            application.api_generate_strategy()
    output = capsys.readouterr().out
    assert f"missing sections after parse: ['{first_missing}'" in output
    assert len(calls) == 2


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
    missing = [key for key, header in _CONTRACT_HEADERS.items()
               if key == 'vision' and header not in prompt]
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
    sections = prompt.splitlines()
    headings = [contract_application._CANONICAL_SECTION_HEADINGS['ar'][key]
                for key in contract_application.STRATEGY_SECTION_ORDER]
    assert [line for line in sections if line in headings] == headings[:1]
    assert 'اكتب 6 أقسام' not in prompt
    assert '## 3. تحليل الفجوات' not in sections
    assert '## 4. خارطة الطريق التنفيذية' not in sections
    assert '## 5. مؤشرات الأداء الرئيسية' not in sections
    assert '## 6. تقييم الجاهزية والمخاطر' not in sections
    assert 'اكتب الآن القسم الأول فقط' in prompt
    assert 'لا ترفق كتلة مزامنة أو أقساماً أخرى' in prompt
    assert '(أنشئ 3 صفوف: خطوات فورية' not in prompt
    assert '12 صفوف مبادرات إجمالاً' not in prompt
    assert '10 صفوف مؤشرات أداء مستقلة' not in prompt
    assert '8 بالضبط' not in prompt
    assert 'أضف أهدافاً أخرى' in prompt


@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'}, {'generation_mode': 'assurance'},
    {'doc_subtype': 'board'}, {'document_type': 'gap_assessment'},
    {'domain': 'Data Management'}, {'language': 'en'},
    {'requested_frameworks': [], 'frameworks': list(_CONTRACT_FRAMEWORKS)},
], ids=['drafting', 'assurance', 'board', 'gap-assessment', 'data', 'english',
        'empty-request-overrides-derived-ccc'])
def test_initial_prompt_keeps_other_contexts_on_existing_contract(
        contract_application, monkeypatch, changes):
    context = _contract_context(**changes)
    prompt = _capture_initial_prompt(contract_application, monkeypatch, context)
    assert 'العقد البنيوي للقسم' not in prompt
    if context['language'] == 'ar':
        assert 'أنشئ 5-7 أهداف' in prompt
        assert '| # | النشاط | المسؤول | الجدول الزمني | المخرجات |' in prompt


def _environment_additions():
    return ('تزيد التهديدات في الخدمات المتصلة مخاطر إساءة الصلاحيات. يراجع محلل الأمن سجلات النفاذ '
            'ويقارنها بالتنبيهات المؤكدة لقياس أثر التهديد على مقدمي الخدمة.\n\n'
            'تعتمد استمرارية الأعمال على استعادة الملفات ذات الأولوية في وقت معلوم. يختبر مالك الخدمة '
            'خطة الاستعادة مع وحدة العمليات ويتابع زمن الانقطاع وأثره على المستفيدين.\n\n'
            '| # | البُعد / التهديد | المصدر / الإشارة | التأثير المحتمل | المبادرة أو الإجراء المرتبط |\n'
            '|---|---|---|---|---|\n' + '\n'.join(
                f'| {i} | الحالة {i} | سجل الخدمة {i} | تكلفة انقطاع الخدمة {i} | اختبار تحقّق {i} |'
                for i in range(1, 6)))



def _structured_environment_reply():
    import json
    threat, business, matrix = _environment_additions().split('\n\n')
    keys = ('dimension', 'evidence', 'impact', 'action')
    categories = ['regulatory', 'threat', 'business', 'threat', 'business']
    rows = [dict(zip(keys, map(str.strip, line.strip('|').split('|')[1:])), category=cat)
            for cat, line in zip(categories, matrix.splitlines()[2:])]
    return json.dumps({'paragraphs': [threat, business], 'rows': rows}, ensure_ascii=False)


def test_environment_matrix_retry_switches_wire_format_and_keeps_source_bytes(monkeypatch, tmp_path):
    import json
    import socket
    def deny_network(*a, **k):
        pytest.fail('provider I/O forbidden')
    monkeypatch.setattr(socket, 'create_connection', deny_network)
    monkeypatch.setattr(socket.socket, 'connect', deny_network)
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('ADMIN_PASSWORD', secrets.token_urlsafe(32))
    monkeypatch.setenv('SECRET_KEY', secrets.token_urlsafe(32))
    monkeypatch.setenv('DATABASE_URL', 'sqlite:///' + str(tmp_path / 'structured-env.db'))
    import app
    original = ('## 3. البيئة التنظيمية والتهديدات\r\n\r\nتحدد اللوائح التنظيمية NCA ECC وNCA DCC و'
                'NCA CCC مسؤوليات المنظمة وملاك خدماتها في حماية المعلومات وتوثيق التفويض وقياس الامتثال.')
    calls = []
    def provider(system, prompt, language):
        calls.append((system, prompt))
        if len(calls) == 1:
            return 'تحليل إضافي لا يحتوي على مصفوفة.'
        assert 'Return exactly one JSON object with paragraphs and rows' in system
        assert 'WRONG — NEVER produce this' not in system
        data = json.loads(prompt.split('ENVIRONMENT_CONTEXT_JSON:\n', 1)[1])
        assert data['existing_source'] == original
        assert data['missing_parts']['missing_structure'] is True
        return _structured_environment_reply()

    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'anthropic')
    monkeypatch.setattr(app, '_generate_anthropic', provider)
    real_cleanup = app.clean_ai_response

    def no_json_cleanup(raw):
        assert not raw.startswith('{')
        return real_cleanup(raw)

    monkeypatch.setattr(app, 'clean_ai_response', no_json_cleanup)
    recovered = app._pr146_recover_provider_environment(original, 'ملف الاختبار', _CONTRACT_FRAMEWORKS)
    assert len(calls) == 2
    assert recovered == original + '\n\n' + _environment_additions().replace('|---|---|---|---|---|', '| --- | --- | --- | --- | --- |')
    assert not app.validate_environment_richness({'environment': recovered}, 'ar')


@pytest.mark.parametrize('defect', [
    'missing_cell', 'duplicate_key', 'one_category', 'duplicate_dimension',
    'injected_column', 'placeholder', 'truncated', 'too_few', 'missing_paragraph',
])
def test_environment_json_renderer_fails_closed_on_malformed_or_incomplete_rows(defect):
    import json
    from release_engine_v3.pr146_environment_evidence import render_structured_environment_matrix
    d = json.loads(_structured_environment_reply())
    rows = d['rows']
    if defect == 'missing_cell':
        rows[0].pop('evidence')
    elif defect == 'one_category':
        for row in rows:
            row['category'] = 'threat'
    elif defect == 'duplicate_dimension':
        rows[1]['dimension'] = rows[0]['dimension']
    elif defect == 'injected_column':
        rows[0]['action'] += ' | عمود غير مصرح به'
    elif defect == 'placeholder':
        rows[0]['evidence'] = 'الدليل غير محدد'
    elif defect == 'too_few':
        rows.pop()
    elif defect == 'missing_paragraph':
        d['paragraphs'].pop()
    raw = json.dumps(d, ensure_ascii=False)
    if defect == 'duplicate_key':
        raw = raw.replace('"evidence":', '"evidence": "سجل آخر", "evidence":', 1)
    if defect == 'truncated':
        raw = raw[:-12]
    with pytest.raises(ValueError, match='environment_supplement_invalid_matrix'):
        render_structured_environment_matrix(raw, 2)

def _numbered_environment_table():
    return ('# | البُعد / التهديد | المصدر / الإشارة | التأثير المحتمل | المبادرة أو الإجراء المرتبط\r\n'
            '---|---|---|---|---\r\n'
            '٣ | تشفير النسخ الاحتياطية | غير محدد | تعطل استرجاع الأرشيف | مراجعة تنبيهات SIEM\r\n'
            '٤ | تسريب المفاتيح | سجل الخزينة | تعطل المصادقة | تدقيق تنبيهات DLP')


def test_numbered_environment_fields_carry_only_their_actual_subject_and_neighboring_cells(
        structural_application, monkeypatch):
    import json
    app = structural_application
    source = _numbered_environment_table()
    action = 'فحص تنبيهات SIEM للتحقق من تشفير النسخ الاحتياطية'

    def provider(prompt, *args, **kwargs):
        manifest = json.loads(prompt.split('ENVIRONMENT_PLACEHOLDERS_JSON:\n')[-1])
        field, = manifest['fields']
        assert (field['row_number'], field['row_label'], field['label']) == (
            '٣', 'تشفير النسخ الاحتياطية', 'المصدر / الإشارة')
        assert field['row_values'] == [
            {'label': 'البُعد / التهديد', 'value': 'تشفير النسخ الاحتياطية'},
            {'label': 'التأثير المحتمل', 'value': 'تعطل استرجاع الأرشيف'},
            {'label': 'المبادرة أو الإجراء المرتبط', 'value': 'مراجعة تنبيهات SIEM'},
        ]
        assert 'تسريب' not in prompt and 'DLP' not in prompt
        assert 'فحص' in manifest['action_starts'] and 'تنبيهات' in manifest['verification_words']
        return json.dumps({'repairs': [{'id': field['id'], 'verification_action': action}]})

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    result = app._pr146_repair_environment_placeholders(source, _contract_context())
    assert result == source.replace('غير محدد', 'لم تتوفر معلومة موثقة في بيانات التقييم؛ '
                                  'خطوة التحقق المقترحة: ' + action)


@pytest.mark.parametrize('action', [
    'فحص تنبيهات DLP للتحقق من تشفير النسخ الاحتياطية',
    'فحص سجل تسريب المفاتيح للتحقق من مصدر التنبيهات',
    'فحص تنبيهات SIEM، ثبت تشفير النسخ الاحتياطية',
    'فحص شهادة شركة الريادة للتحقق من المصدر',
])
def test_environment_verification_refuses_other_rows_new_evidence_and_asserted_outcomes(
        structural_application, monkeypatch, action):
    import json
    app = structural_application
    source = _numbered_environment_table()
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs:
                        json.dumps({'repairs': [{'id': 1, 'verification_action': action}]}))
    with pytest.raises(app.RepairError, match='environment_placeholder_action_invalid'):
        app._pr146_repair_environment_placeholders(source, _contract_context())


@pytest.mark.parametrize('source', [
    '# | القطاع | الملاحظات\n---|---|---\n٣ | غير محدد | قطاع هذه الخدمة',
    '# | التهديد | الملاحظات\n---|---|---\n٣ | الخطر الخارجي | القطاع: غير محدد',
])
def test_numbered_environment_rows_cannot_borrow_an_organization_fact_without_its_identity(
        structural_application, monkeypatch, source):
    app = structural_application
    monkeypatch.setattr(app, 'generate_ai_content',
                        lambda *args, **kwargs: pytest.fail('Required fact has no matching row identity'))
    with pytest.raises(app.RepairError, match='required_fact_missing'):
        app._pr146_repair_environment_placeholders(source, {'sector': 'حكومي'})


@pytest.mark.parametrize('shape', ['matrix', 'bullets', 'no-structure', 'two-families', 'english'])
def test_environment_binding_keeps_accepted_narrative_and_matrix(shape):
    from types import SimpleNamespace
    from release_engine_v3.pr146_environment_evidence import bind_provider_environment

    first = ('تدير الجهة سجلات اللوائح التنظيمية وضوابط NCA CCC وتوثق الالتزامات المرتبطة '
             'بالعقود وتحدد جهة الاعتماد والمهل الزمنية لكل خدمة خاضعة للامتثال.')
    source = '## 3. البيئة التنظيمية والتهديدات\n\n' + first + '\n\n' + _environment_additions()
    if shape in ('bullets', 'no-structure'):
        source = source.partition('\n\n|')[0]
        if shape == 'bullets':
            source += '\n\n' + '\n'.join(
                f'- توثيق المتطلب التشغيلي رقم {i} ومتابعة التزام مالك خدمة الاختبار بنتيجة الضبط.'
                for i in range(1, 4))
    if shape == 'two-families':
        source += '\n\n## 4. تحليل الفجوات\nنص منفصل'
    document = SimpleNamespace(environment_context='prior')
    result = bind_provider_environment(source, 'en' if shape == 'english' else 'ar', document)
    if shape in ('matrix', 'bullets'):
        assert result == source
        assert first in document.environment_context
        assert 'استمرارية الأعمال' in document.environment_context
        assert '| الحالة' not in document.environment_context
    else:
        assert result is None and document.environment_context == 'prior'


@pytest.mark.parametrize('reply_type', ['additions', 'own-heading', 'echo', 'thin', 'wrong-section'])
def test_existing_partial_environment_gets_one_append_only_provider_completion(
        structural_application, monkeypatch, reply_type):
    app = structural_application
    original_paragraph = ('تحدد اللوائح التنظيمية NCA ECC وNCA DCC وNCA CCC مسؤوليات المنظمة '
                          'وملاك خدماتها في حماية المعلومات وتوثيق التفويض وقياس الامتثال.')
    original = app._CANONICAL_SECTION_HEADINGS['ar']['environment'] + '\r\n\r\n' + original_paragraph
    additions = _environment_additions()
    raw = {'additions': additions, 'echo': original_paragraph + '\n\n' + additions,
           'own-heading': app._CANONICAL_SECTION_HEADINGS['ar']['environment'] + '\n' + additions,
           'thin': 'سطر غير مكتمل',
           'wrong-section': '## 4. تحليل الفجوات\n\n' + additions}[reply_type]
    calls = []

    def provider(prompt, **kwargs):
        calls.append(prompt)
        return raw
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    if reply_type in ('thin', 'wrong-section'):
        with pytest.raises(app.RepairError):
            app._pr146_complete_provider_environment(original, 'ملف جهة تجريبية', _CONTRACT_FRAMEWORKS)
    else:
        merged = app._pr146_complete_provider_environment(original, 'ملف جهة تجريبية', _CONTRACT_FRAMEWORKS)
        assert merged.startswith(original + '\n\n')
        assert merged.count(original_paragraph) == 1
        assert app.validate_environment_richness({'environment': merged}, 'ar') == []
    assert len(calls) == 1
    assert original in calls[0] and 'NCA CCC' in calls[0]


@pytest.mark.parametrize('partial_environment', [False, True])
@pytest.mark.parametrize('kpi_envelope', ['bare', 'preface-fence-subtitle', 'named-no-outer', 'ancillary', 'mixed'])
def test_missing_sections_use_requested_families_and_existing_source(
        contract_application, monkeypatch, partial_environment, kpi_envelope):
    app = contract_application
    source = 'وصف نتائج المنظمة وتبريرها بمؤشرات ومصادر قياس واضحة. ' * 7
    heads = app._CANONICAL_SECTION_HEADINGS['ar']
    first_reply = '\n[SECTION]\n'.join((
        heads['vision'] + '\n' + source, _structural_sections()['pillars'],
        '## 3. تحليل الفجوات\n' + source))
    if partial_environment:
        first_reply += ('\n[SECTION]\n' + heads['environment'] + '\n\n'
                        + 'تلتزم الجهة بالمتطلبات التنظيمية NCA ECC وNCA DCC وNCA CCC. ' * 6)
    observations = []

    def transport(prompt, *args, **kwargs):
        return _environment_additions() if 'لإلحاقها بالنص الحالي' in prompt else first_reply

    def capture_fill(**kwargs):
        key = kwargs['section_key']
        sections = dict(kwargs['sections'])
        observations.append((key, sections, kwargs['domain_context'], kwargs['diagnostic_context'],
                             kwargs['first_guide_batch'], kwargs['kpi_main_only']))
        if key == 'environment':
            return heads[key] + '\n' + source
        if key == 'roadmap':
            return heads['roadmap'] + '\n' + _structural_sections()['roadmap'].split('\n', 1)[1]
        if key == 'kpis':
            main = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء')[0]
            table = main[main.index('|'):].strip()
            return {
                'bare': table,
                'preface-fence-subtitle': 'إليك جدول القياس.\n```markdown\n### مؤشرات الأداء:\n' + table + '\n```',
                'named-no-outer': '## ٦. مؤشرات الأداء الرئيسية (KPIs)\n'
                                  + '\n'.join(line.strip('|') for line in table.splitlines()),
                'ancillary': '### أدلة تقييم مؤشرات الأداء\n\n| الخطوة | الإجراء |\n|---|---|\n| 1 | جمع الأدلة |',
                'mixed': '### تحليل الفجوات\n\n' + table,
            }[kpi_envelope]
        raise _PromptBoundaryReached()

    monkeypatch.setattr(app, 'generate_ai_content', transport)
    monkeypatch.setattr(app, 'ai_repair_strategy_section', capture_fill)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context('/api/generate-strategy', method='POST',
                                      json=_contract_context()):
        from flask import session
        session['user_id'] = 146
        kpi_invalid = kpi_envelope in ('ancillary', 'mixed')
        if kpi_invalid:
            response, status = app.api_generate_strategy()
            assert status == 422
            assert response.get_json()['blocking_errors'] == ['strategy_generation_stage_incomplete:kpis']
        else:
            with pytest.raises(_PromptBoundaryReached):
                app.api_generate_strategy()
    assert [obs[0] for obs in observations] == (
        ([] if partial_environment else ['environment']) + ['roadmap', 'kpis']
        + ([] if kpi_invalid else ['confidence']))
    if partial_environment:
        assert 'تلتزم الجهة' in observations[0][1]['environment']
        assert 'استمرارية الأعمال' in observations[0][1]['environment']
    assert observations[0][1]['gaps'].splitlines()[0] == heads['gaps']
    assert set(observations[0][2]['selected_frameworks']) == set(_CONTRACT_FRAMEWORKS)
    assert 'Cloud service ownership' in observations[0][3]
    assert observations[-1][1]['environment'].splitlines()[0] == heads['environment']
    assert observations[-1][1]['roadmap'].startswith(heads['roadmap'])
    assert not any(entry[4] for entry in observations)
    assert [entry[0] for entry in observations if entry[5]] == ['kpis']
    if kpi_envelope in ('ancillary', 'mixed'):
        assert not observations[-1][1].get('kpis')
    else:
        assert observations[-1][1]['kpis'].startswith(heads['kpis'] + '\n\n|')
        assert '#### دليل تقييم' not in observations[-1][1]['kpis']


@pytest.mark.parametrize('section', ['gaps', 'kpis'])
def test_absent_section_first_batch_keeps_full_main_schema(section):
    from release_engine_v3.pr146_provider_contract import provider_section_contract, provider_section_header
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS

    initial = provider_section_contract(section, 'ar', first_guide_batch=True)
    full = provider_section_contract(section, 'ar')
    for prompt in (initial, full):
        assert provider_section_header(section) in prompt
        if section == 'gaps':
            assert 'الحد الأدنى: 10' not in prompt
            assert 'يتحدد عدد الصفوف بالمسائل الجوهرية' in prompt
        else:
            assert f"الحد الأدنى: {PROVIDER_SECTION_MIN_ROWS[section]}" in prompt
        assert '4 خطوات' in prompt
    assert 'أول 4 صفوف فقط' in initial and 'أول 4 صفوف فقط' not in full
    if section == 'kpis':
        assert 'يجب أن يساوي عدد الأدلة عدد صفوف المؤشرات' not in initial
        assert 'يجب أن يساوي عدد الأدلة عدد صفوف المؤشرات' in full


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
    {'requested_frameworks': []},
], ids=['drafting', 'assurance', 'board', 'policy', 'data', 'english', 'empty'])
def test_synthesis_preserves_existing_other_context_noop(
        contract_application, key, changes):
    import copy
    sections = _legacy_deficient_sections()
    before = copy.deepcopy(sections)
    _run_contract_synth(contract_application, key, sections, _contract_context(**changes))
    assert sections == before


@pytest.mark.parametrize('frameworks', [['nca_ecc'], ['nca_ecc', 'nca_dcc']])
def test_narrow_framework_selection_receives_provider_contract(
        contract_application, monkeypatch, frameworks):
    context = _contract_context(requested_frameworks=frameworks, frameworks=frameworks)
    prompt = _capture_initial_prompt(contract_application, monkeypatch, context)
    assert 'العقد البنيوي للقسم' in prompt
    assert 'هدفاً واحداً لقياس الامتثال للأطر المختارة' in prompt
    assert 'حماية البيانات وفق DCC' not in prompt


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
        assert '8 بالضبط' not in prompt
        assert 'أضف أهدافاً أخرى' in prompt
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


def test_shared_objective_contract_uses_priority_coverage_not_exact_count():
    from release_engine_v3.document_quality_spec import (
        REQUIRED_SO_FAMILIES, REQUIRED_PILLAR_TITLES,
        MIN_PILLAR_INITIATIVES, MAX_PILLAR_INITIATIVES, MAX_ROADMAP_ROWS,
    )
    from release_engine_v3.pr146_provider_contract import provider_section_contract
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS
    assert PROVIDER_SECTION_MIN_ROWS['vision'] <= len(REQUIRED_SO_FAMILIES)
    prompt = provider_section_contract('vision')
    assert '8 بالضبط' not in prompt
    assert 'أضف أهدافاً أخرى' in prompt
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


@pytest.mark.parametrize('mutation', ['duplicate-family', 'missing-family', 'duplicate-ninth-objective', 'bare-percent'])
def test_shared_sufficiency_keeps_dqs_objective_blockers(mutation):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    source = _contract_sections()['vision']
    lines = source.splitlines()
    row_indices = [i for i, line in enumerate(lines) if line.startswith('| ') and line[2:3].isdigit()]
    if mutation == 'duplicate-ninth-objective':
        lines.append(lines[row_indices[0]].replace('| 1 |', '| 9 |', 1))
    elif mutation == 'bare-percent':
        cells = lines[row_indices[0]].split('|')
        cells[3] = ' 90% '
        lines[row_indices[0]] = '|'.join(cells)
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


@pytest.mark.parametrize('extra', [
    '| 9 | متابعة ضمان الموردين لخدمات الجهة الحرجة | ≥ 90% من عقود الموردين الحرجة المراجعة في سجل الجهة | متابعة الأدلة التعاقدية لخدمات غيم-73 الحرجة | 12 شهراً |',
    '| 9 | خفض مدة استرداد الحسابات المميزة عبر IAM | ≤ 4 ساعات متوسط استرداد الحسابات المميزة الموقوفة في غيم-73 | تقليص تعطل فرق التشغيل عند إيقاف الحسابات المميزة | 12 شهراً |',
])
def test_ninth_measurable_objective_preserved_across_provider_and_final_quality(extra):
    import json
    import re
    from release_engine_v3.document_quality_spec import _evaluate_canonical_sections
    from release_engine_v3.pr146_provider_contract import (
        provider_section_contract_defects, section_meets_provider_contract,
    )
    from release_engine_v3.pr146_objective_scope import merge_objective_scope, plan_objective_scope
    sections = _contract_sections()
    rows = sections['vision'].splitlines()
    last = next(i for i, line in enumerate(rows) if line.startswith('| 8 |'))
    rows.insert(last + 1, extra)
    sections['vision'] = '\n'.join(rows)
    assert section_meets_provider_contract('vision', sections['vision']), (
        provider_section_contract_defects('vision', sections['vision']))
    result = _evaluate_canonical_sections(sections)['section_results']['strategic_objectives']
    assert result['passed'] and result['row_count'] == 9
    rows[last + 1] = extra.replace(extra.split('|')[3], ' 90% ', 1)
    bad = '\n'.join(rows)
    codes = provider_section_contract_defects('vision', bad)
    assert 'so_target_percent_only' in codes
    plan = plan_objective_scope(bad, codes, 8)
    assert plan and plan.scope_ids == ('9',)
    scope = ('من عقود الموردين للخدمات الحرجة في سجل الجهة'
             if 'الموردين' in extra else 'من الحسابات المميزة المستعادة في سجل الهوية')
    repaired = merge_objective_scope(plan, json.dumps({
        'scopes': [{'id': '9', 'scope': scope,
                    'proposed_measure': None}],
        'awareness': None,
    }, ensure_ascii=False))
    assert section_meets_provider_contract('vision', repaired)
    assert f'90% ({scope})' in repaired
    original_rows = [line for line in rows if re.match(r'^\| [1-8] \|', line)]
    assert len(original_rows) == 8 and all(row in repaired for row in original_rows)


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


def test_scoped_roadmap_governance_label_and_bilingual_charter_reach_balance_gate(
        contract_application):
    from release_engine_v3.pr146_provider_contract import provider_section_contract
    missing = contract_application._compute_missing_cyber_roadmap_balance_topics
    assert 'governance_committee' not in missing(provider_section_contract('roadmap'), ['nca_ecc'])
    assert 'governance_committee' not in missing('ميثاق لجنة حوكمة CISO', ['nca_ecc'])
    assert 'governance_committee' in missing('عقد اجتماع إداري شهري', ['nca_ecc'])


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
    monkeypatch.setenv('ADMIN_PASSWORD', secrets.token_urlsafe(32))
    monkeypatch.setenv('SECRET_KEY', secrets.token_urlsafe(32))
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


def _multiple_incomplete_provider_pillars(*, partial=False):
    import re
    from release_engine_v3.pr146_pillar_repair import _initiative_table
    from tests.fixtures.pr146_provider_strategy import provider_sections

    pieces = re.split(r'(?=^### )', provider_sections()['pillars'], flags=re.M)
    keep = {1: 0, 2: 0, 3: 3, 4: 2}
    replies = []
    for n in range(1, 5):
        body = pieces[n].replace('### ', f'### الركيزة {n}: ', 1)
        if n == 3:
            body = body.replace('الهوية وحماية البيانات', 'إدارة الهوية والوصول وحماية البيانات', 1)
        span, header, indices, rows = _initiative_table(body)
        k = keep[n]
        if n == 3:
            pieces[n] = body
            continue
        response = {'number': n, 'rows': [dict(zip(indices, cells)) for cells in rows[k:]]}
        start, end = span
        old = body[start:end].splitlines()
        if partial and n == 2:
            # A real initiative arrived with a named description and no owner
            # or deliverable columns. Preserve both supplied cells and bind
            # only the missing fields to this exact initiative row.
            k = 1
            response['rows'] = [dict(zip(indices, cells)) for cells in rows[k:]]
            response['row_updates'] = [{'row_id': 1, 'fields': {
                'owner': rows[0][3], 'deliverable': rows[0][2]}}]
            kept = 'المبادرة | الوصف\n---|---\n' + ' | '.join(rows[0][:2])
        elif k:
            kept = '\n'.join(old[:2 + k])
        else:
            kept = ''
        pieces[n] = body[:start] + kept + '\n\n' + body[end:]
        replies.append(response)
    return ''.join(pieces), replies, pieces


@pytest.mark.parametrize('partial', [False, True])
def test_multiple_pillar_deficits_share_one_additive_provider_call(
        structural_application, monkeypatch, partial):
    import json
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.document_quality_spec import _parse_pillar_initiative_rows
    app = structural_application
    source, replies, before = _multiple_incomplete_provider_pillars(partial=partial)
    sections = {'pillars': source}
    calls = []
    def provider(prompt, *args, **kwargs):
        request = json.loads(prompt.split('PILLAR_REPAIRS_JSON:\n')[-1])
        calls.append(request)
        assert [(x['number'], x['rows_needed']) for x in request['targets']] == [
            (1, 3), (2, 2 if partial else 3), (4, 1)]
        assert request['targets'][2]['source_rows'][0]['facts']['initiative'] in before[4]
        return json.dumps({'pillars': replies}, ensure_ascii=False)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    assert _run_structural_repair(app, sections, 'pillars', _contract_context())
    assert len(calls) == 1 and section_meets_provider_contract('pillars', sections['pillars'])
    assert before[3] in sections['pillars']
    assert all(line in sections['pillars'] for line in before[4].splitlines() if line.strip())
    assert len(_parse_pillar_initiative_rows(sections['pillars'])) == 12
    if partial:
        for value in replies[1]['row_updates'][0]['fields'].values():
            assert value in sections['pillars']


@pytest.mark.parametrize('defect', ['wrong_pillar', 'missing_row', 'source_owner', 'sibling_name', 'filler'])
def test_multi_pillar_patch_rejects_changed_source_facts_or_wrong_targets(
        structural_application, monkeypatch, defect):
    import json
    from release_engine_v3.pr146_pillar_repair import _initiative_table
    app = structural_application
    source, replies, before = _multiple_incomplete_provider_pillars()
    if defect == 'wrong_pillar':
        replies[0]['number'] = 3
    elif defect == 'missing_row':
        replies[0]['rows'].pop()
    elif defect == 'source_owner':
        replies[2]['row_updates'] = [{'row_id': 1, 'fields': {'owner': 'مالك بديل'}}]
    elif defect == 'sibling_name':
        replies[0]['rows'][0]['initiative'] = _initiative_table(before[3])[3][0][0]
    else:
        replies[0]['rows'][0]['deliverable'] = '-'
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs:
                        json.dumps({'pillars': replies}, ensure_ascii=False))
    sections = {'pillars': source}
    with pytest.raises(app.RepairError):
        _run_structural_repair(app, sections, 'pillars', _contract_context())
    assert sections == {'pillars': source}


@pytest.mark.parametrize('ambiguous', [False, True])
def test_complete_pillar_reply_contributes_only_unambiguous_additions_and_keeps_source_rows(
        structural_application, monkeypatch, ambiguous):
    import re
    from release_engine_v3.pr146_pillar_repair import _initiative_table
    from tests.fixtures.pr146_provider_strategy import provider_sections

    app = structural_application
    source, _, original = _multiple_incomplete_provider_pillars()
    sections = {'pillars': source}
    parts = re.split(r'(?=^### )', provider_sections()['pillars'], flags=re.M)
    _, _, idx, rows = _initiative_table(parts[4])
    owner = rows[0][idx['owner']]
    parts[4] = parts[4].replace(owner, 'مالك آخر لم يرد في المصدر', 1)
    if ambiguous:
        parts[4] = parts[4].replace(rows[0][idx['initiative']], 'مبادرة بديلة مستقلة', 1)
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs: ''.join(parts))
    if ambiguous:
        with pytest.raises(app.RepairError, match='ambiguous_additions'):
            _run_structural_repair(app, sections, 'pillars', _contract_context())
        assert sections == {'pillars': source}
    else:
        assert _run_structural_repair(app, sections, 'pillars', _contract_context())
        assert 'مالك آخر لم يرد في المصدر' not in sections['pillars']
        assert owner in sections['pillars'] and original[3] in sections['pillars']


def test_multi_pillar_rebinds_named_source_aliases_preserving_companion_column(
        structural_application, monkeypatch):
    import json
    from release_engine_v3.document_quality_spec import _parse_pillar_initiative_rows
    app = structural_application
    source, replies, before = _multiple_incomplete_provider_pillars(partial=True)
    source = source.replace('المبادرة | الوصف\n---|---\n',
                            'المبادرات المقترحة | تفاصيل المبادرة | أولوية التنفيذ\n---|---|---\n', 1)
    lines = source.splitlines()
    index = next(i for i, line in enumerate(lines) if line.startswith('المبادرات المقترحة'))
    lines[index + 2] += ' | الأولوية المعتمدة في محضر الحالة'
    source = '\n'.join(lines)
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs:
                        json.dumps({'pillars': replies}, ensure_ascii=False))
    sections = {'pillars': source}
    assert _run_structural_repair(app, sections, 'pillars', _contract_context())
    assert 'أولوية التنفيذ' in sections['pillars'] and 'الأولوية المعتمدة في محضر الحالة' in sections['pillars']
    assert len(_parse_pillar_initiative_rows(sections['pillars'])) == 12


@pytest.mark.parametrize('target', [1, 2, 4])
def test_single_incomplete_non_third_pillar_accepts_owned_json_rows(
        structural_application, monkeypatch, target):
    import json
    import re
    from release_engine_v3.pr146_pillar_repair import _initiative_table
    from tests.fixtures.pr146_provider_strategy import provider_sections
    app = structural_application
    parts = re.split(r'(?=^### )', provider_sections()['pillars'], flags=re.M)
    span, _, idx, rows = _initiative_table(parts[target])
    lastline = parts[target][span[0]:span[1]].splitlines()[-1]
    parts[target] = parts[target].replace(lastline, '', 1)
    response = {'pillars': [{'number': target, 'rows': [dict(zip(idx, rows[-1]))]}]}
    def provider(prompt, *args, **kwargs):
        manifest = json.loads(prompt.split('PILLAR_REPAIRS_JSON:\n')[1])
        assert [(r['number'], r['rows_needed']) for r in manifest['targets']] == [(target, 1)]
        return json.dumps(response, ensure_ascii=False)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'pillars': ''.join(parts)}
    assert _run_structural_repair(app, sections, 'pillars', _contract_context())
    assert all(part in sections['pillars'] for i, part in enumerate(parts) if i != target)
    assert lastline in sections['pillars']


def test_pillar_additive_repair_extends_only_weak_original_fields(
        structural_application, monkeypatch):
    import json
    from release_engine_v3.pr146_pillar_repair import _initiative_table, multi_pillar_extensions_preserved
    app = structural_application
    source, replies, blocks = _multiple_incomplete_provider_pillars()
    _, _, _, rows = _initiative_table(blocks[4])
    short, short_output = 'اختبار النسخ الاحتياطية', 'توثيق'
    source = source.replace(rows[0][1], short, 1).replace(rows[0][2], short_output, 1)
    replies[-1]['row_updates'] = [{'row_id': 1, 'fields': {
        'description': 'ضمن دورة معلومة للتحقق من سلامة النتائج عند انتهاء الاختبار',
        'deliverable': 'سجل نتائج الاسترجاع مع أزمنة التنفيذ وحالات الاختبار'}}]
    monkeypatch.setattr(app, 'generate_ai_content', lambda *a, **k:
                        json.dumps({'pillars': replies}, ensure_ascii=False))
    sections = {'pillars': source}
    assert _run_structural_repair(app, sections, 'pillars', _contract_context())
    result = sections['pillars']
    assert short + ' ضمن دورة' in result and short_output + ' سجل نتائج' in result
    assert multi_pillar_extensions_preserved(source, result)
    assert not multi_pillar_extensions_preserved(source, result.replace(rows[0][3], 'مالك بديل', 1))
    assert not multi_pillar_extensions_preserved(source, result.replace(short + ' ضمن', 'بديل ضمن', 1))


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
    elif key == 'gaps':
        # A one-row fixture exercises the malformed/incomplete repair path
        # without treating a complete nine-row analysis as defective.
        from release_engine_v3.pr146_gap_guides import inspect_gap_guides
        cov = inspect_gap_guides(complete)
        heading, _, body = complete.partition('\n')
        headers = [line for line in body.splitlines() if line.strip().startswith('|')][:2]
        def subset(n):
            rows = [row.raw.rstrip() for row in cov.rows[:n]]
            guides = [cov.valid_guide_blocks[row.gap_id].strip() for row in cov.rows[:n]]
            return heading + '\n\n' + '\n'.join(headers + rows) + '\n\n' + '\n\n'.join(guides)
        sections[key], complete = subset(1), subset(2)
    else:
        sections[key] = re.sub(r'^\|\s*(?:10|11|12)\s*\|[^\n]*\n?',
                               '', complete, flags=re.M)
    return sections, complete


def _run_structural_repair(application, sections, key, context):
    return application._pr146_repair_structural_provider_section(
        sections, key, context['language'], context,
        validation_error='existing structural section is incomplete')


@pytest.mark.parametrize('lang,absence,governance', [
    ('ar', 'أبلغت الجهة عن غياب هيكل تنظيمي معتمد', 'مسؤوليات إدارة الأمن السيبراني'),
    ('en', 'Absence of a Cybersecurity Department / CISO', 'Cybersecurity governance responsibilities'),
])
@pytest.mark.parametrize('structure', ['hybrid', 'none'])
def test_cyber_gap_repair_binds_governance_claim_to_reported_structure(
        structural_application, monkeypatch, lang, absence, governance, structure):
    application = structural_application
    context = _contract_context(language=lang, org_structure=structure)
    domain = application.get_strategy_domain_context(
        'Cyber Security', lang, selected_frameworks=context['requested_frameworks'])
    captured = []

    def capture(prompt, **kwargs):
        captured.append(prompt)
        raise _PromptBoundaryReached()

    monkeypatch.setattr(application, 'generate_ai_content', capture)
    with pytest.raises(_PromptBoundaryReached):
        application.ai_repair_strategy_section(
            section_key='gaps', sections={'gaps': ''}, lang=lang, domain_context=domain,
            org_structure_is_none=structure == 'none', request_context=context,
            diagnostic_context='Org structure: ' + structure, generation_mode='consulting')
    assert len(captured) == 1
    prompt = captured[0]
    assert (absence in prompt) == (structure == 'none')
    assert (governance in prompt) == (lang == 'ar' or structure == 'hybrid')
    if lang == 'ar':
        assert 'عدم وجود CISO' not in prompt
    assert 'SOC' in prompt and 'SIEM' in prompt and 'CSIRT' in prompt


def _structural_api_prompt(application, monkeypatch, context, key='pillars', source=None):
    """Reach the real API structural caller after parsing the initial response."""
    import re
    sections = _structural_sections()
    sections['environment'] += '\n\n' + _environment_additions()
    if source is not None:
        sections[key] = source
    else:
        section_header = (_CONTRACT_HEADERS[key] if key != 'confidence'
                          else '| # | العامل | الوصف | الأهمية |')
        if key == 'confidence':
            sections[key] = _structural_confidence_fixture()
        sections[key] = sections[key].replace(
            section_header, '| أعمدة غير مكتملة | القيمة |', 1)
    order = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis', 'confidence')
    seed = '\n\n[SECTION]\n\n'.join(
        re.sub(r'^##\s*', f'## {number}. ', sections[name], count=1)
        for number, name in enumerate(order, 1))
    captured = []
    headings = {'pillars': 'الركائز الاستراتيجية', 'gaps': 'تحليل الفجوات', 'kpis': 'مؤشرات الأداء الرئيسية',
                'confidence': 'تقييم الثقة والمخاطر'}
    def provider(prompt, language='en', **kwargs):
        if not captured:
            captured.append(('initial', prompt))
            return seed
        if headings[key] in prompt or (key == 'kpis' and 'REQUESTED_KPI_GUIDES_JSON' in prompt) \
                or (key == 'gaps' and 'REQUESTED_GAPS_JSON' in prompt):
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
        if key == 'gaps':
            sections[key] = candidate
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


def _structural_confidence_fixture(*, trajectory=True, owner=True):
    """Synthetic complete section; no live rejected response was available."""
    lines = [
        '## 7. تقييم الثقة والمخاطر', '', '**درجة الثقة:** 78%', '',
        '### مبررات التقييم', '',
        'تعكس مبررات التقييم فجوات التشغيل المعتمدة ونطاق الخدمات لدى الجهة. '
        'مستوى النضج الحالي تطويري ويتطلب إثبات التنفيذ الفعلي للضوابط.', '',
        '### عوامل النجاح الحرجة', '',
        '| # | العامل | الوصف | الأهمية |', '|---|---|---|---|',
    ]
    lines += [f'| {i} | عامل نجاح {i} | متابعة أدلة الخدمة {i} وفق NCA ECC | عالٍ |'
              for i in range(1, 6)]
    lines += ['', '### المخاطر الرئيسية', '',
              '| # | المخاطر | الاحتمالية | التأثير | خطة المعالجة |'
              + (' المالك |' if owner else ''),
              '|---|---|---|---|---|' + ('---|' if owner else '')]
    lines += [f'| {i} | خطر الخدمة {i} | متوسط | عالٍ | اختبار استعادة الخدمة {i} وفق NCA DCC '
              'مع توثيق أدلة النسخ الاحتياطي واعتماد مالك الخدمة ضمن خطة التعافي |'
              + (f' مالك الخدمة {i} |' if owner else '') for i in range(1, 7)]
    if trajectory:
        lines += ['', '**مسار تطور النضج:** المستوى المستهدف محدد خلال 18 شهرًا '
                  'بشرط تنفيذ المبادرات وتوفير الميزانية ومراجعة أدلة NCA CCC.']
    return '\n'.join(lines)


@pytest.mark.parametrize('omit_mode', [False, True])
def test_structural_confidence_actual_api_requests_complete_contract(
        structural_application, monkeypatch, omit_mode):
    context = _contract_context()
    if omit_mode:
        context.pop('generation_mode')
    prompt, calls = _structural_api_prompt(
        structural_application, monkeypatch, context, key='confidence')
    for required in ('**درجة الثقة:** NN%', '### مبررات التقييم',
                     '| خطة المعالجة | المالك |', '12–24',
                     '<existing_section>', '</existing_section>'):
        assert required in prompt
    assert 'صفان حقيقيان على الأقل' not in prompt
    assert 'بحد أدنى 5 صفوف' in prompt
    assert len([item for item in calls if item[0] == 'confidence']) == 1


def test_structural_confidence_legacy_api_prompt_unchanged(
        structural_application, monkeypatch):
    prompt, _ = _structural_api_prompt(
        structural_application, monkeypatch,
        _contract_context(generation_mode='drafting'), key='confidence')
    assert 'صفان حقيقيان على الأقل في كل جدول' in prompt
    assert '**درجة الثقة:** NN%' not in prompt


def test_structural_confidence_complete_source_noop(structural_application):
    import copy
    sections = {'confidence': _structural_confidence_fixture()}
    before = copy.deepcopy(sections)
    assert structural_application.validate_confidence_richness(
        sections, 'ar', generation_mode='consulting') == []
    from release_engine_v3.document_quality_spec import check_risk_register_schema
    assert check_risk_register_schema(sections['confidence'])[0] == []
    assert not _run_structural_repair(
        structural_application, sections, 'confidence', _contract_context())
    assert sections == before


@pytest.mark.parametrize('old_owner', [True, False])
def test_structural_confidence_completes_actual_richness_contract_in_one_call(
        structural_application, monkeypatch, old_owner):
    import copy
    source = _structural_confidence_fixture(trajectory=False, owner=old_owner)
    sections = {'confidence': source, 'vision': 'unchanged source outside repair'}
    before, calls = copy.deepcopy(sections), []
    candidate = _structural_confidence_fixture()
    assert [code for code, _ in structural_application.validate_confidence_richness(
        sections, 'ar', generation_mode='consulting')] == [
            'confidence_maturity_trajectory_missing']
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    assert _run_structural_repair(
        structural_application, sections, 'confidence', _contract_context())
    assert len(calls) == 1
    if old_owner:
        assert 'استكمل فقرة مسار النضج فقط' in calls[0] and source not in calls[0]
    else:
        assert source in calls[0]
    assert sections['confidence'] == candidate
    assert sections['vision'] == before['vision']
    assert structural_application.validate_confidence_richness(
        sections, 'ar', generation_mode='consulting') == []


@pytest.mark.parametrize('missing', [
    'score', 'justification', 'trajectory', 'risk-row', 'owner', 'risk-over-limit',
])
def test_structural_confidence_incomplete_candidate_keeps_exact_entry_source(
        structural_application, monkeypatch, missing):
    import copy
    source = _structural_confidence_fixture(trajectory=False)
    sections = {'confidence': source}
    before, calls = copy.deepcopy(sections), []
    candidate = _structural_confidence_fixture()
    if missing == 'score':
        candidate = candidate.replace('**درجة الثقة:** 78%', '')
    elif missing == 'justification':
        candidate = candidate.replace('مبررات', 'تفاصيل')
    elif missing == 'trajectory':
        candidate = _structural_confidence_fixture(trajectory=False)
    elif missing == 'owner':
        candidate = _structural_confidence_fixture(owner=False)
    elif missing == 'risk-over-limit':
        row = next(line for line in candidate.splitlines() if line.startswith('| 6 | خطر الخدمة'))
        candidate = candidate.replace(row, '\n'.join([row] + [
            row.replace('6', str(i)) for i in (7, 8, 9)]))
    else:
        candidate = '\n'.join(line for line in candidate.splitlines()
                              if not line.startswith(('| 5 | خطر الخدمة', '| 6 | خطر الخدمة')))
    from release_engine_v3.document_quality_spec import check_risk_register_schema
    assert (structural_application.validate_confidence_richness(
        {'confidence': candidate}, 'ar', generation_mode='consulting')
        or check_risk_register_schema(candidate)[0])
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    with pytest.raises(structural_application.RepairError) as raised:
        _run_structural_repair(
            structural_application, sections, 'confidence', _contract_context())
    assert raised.value.section == 'confidence'
    assert 'canonical_contract_incomplete' in str(raised.value)
    assert len(calls) == 1 and sections == before


@pytest.mark.parametrize('old,new', [
    ('متابعة أدلة الخدمة 1', 'متابعة بديلة غير معتمدة'),
    ('اختبار استعادة الخدمة 1', 'معالجة بديلة غير معتمدة'),
    ('مالك الخدمة 1', 'مالك آخر غير معتمد'),
])
def test_structural_confidence_preserves_existing_success_and_risk_facts(
        structural_application, monkeypatch, old, new):
    import copy
    sections = {'confidence': _structural_confidence_fixture(trajectory=False)}
    before, calls = copy.deepcopy(sections), []
    candidate = _structural_confidence_fixture().replace(old, new)
    assert structural_application.validate_confidence_richness(
        {'confidence': candidate}, 'ar', generation_mode='consulting') == []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    with pytest.raises(structural_application.RepairError,
                       match='source_rows_removed_or_changed'):
        _run_structural_repair(
            structural_application, sections, 'confidence', _contract_context())
    assert len(calls) == 1 and sections == before


def test_structural_confidence_does_not_reuse_one_risk_for_two_source_rows(
        structural_application, monkeypatch):
    candidate = _structural_confidence_fixture()
    source = _structural_confidence_fixture(trajectory=False)
    with_owner = next(line for line in source.splitlines() if line.startswith('| 1 | خطر'))
    without_owner = with_owner.rsplit('|', 2)[0] + ' |'
    source = source.replace(with_owner, without_owner + '\n' + with_owner)
    sections = {'confidence': source}
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: candidate)

    with pytest.raises(structural_application.RepairError, match='source_rows_removed_or_changed'):
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections == {'confidence': source}

    # A second row with the same risk facts can supply a missing owner.
    # Its order relative to the row with the original owner is immaterial.
    other_owner = with_owner.replace('مالك الخدمة 1 |', 'مالك بديل |')
    for first, second in ((with_owner, other_owner), (other_owner, with_owner)):
        separate_matches = candidate.replace(with_owner, first + '\n' + second)
        assert structural_application._pr146_confidence_rows_preserved(source, separate_matches)


@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'}, {'generation_mode': 'assurance'},
    {'requested_frameworks': []}, {'document_type': 'summary'},
])
def test_structural_confidence_scoped_out_source_unchanged(structural_application, changes):
    sections = {'confidence': _structural_confidence_fixture(trajectory=False)}
    before = dict(sections)
    assert not _run_structural_repair(
        structural_application, sections, 'confidence', _contract_context(**changes))
    assert sections == before


@pytest.mark.parametrize('scoped,owner,trajectory,expected', [
    (True, True, True, True), (True, True, False, False),
    (True, False, True, False), (False, False, True, True),
])
def test_structural_confidence_actual_detector_accepts_complete_owned_schema(
        structural_application, scoped, owner, trajectory, expected):
    """Execute the actual nested structural detector, retaining real validators."""
    import ast
    from pathlib import Path
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    application = structural_application
    source = Path(application.__file__).read_text()
    api = next(node for node in ast.parse(source).body
               if isinstance(node, ast.FunctionDef) and node.name == 'api_generate_strategy')
    detector = next(node for node in ast.walk(api)
                    if isinstance(node, ast.FunctionDef) and node.name == '_validate_strategy_structure')
    namespace = dict(vars(application), _canonical_provider_contract=scoped,
                     _generation_mode='consulting',
                     section_meets_provider_contract=section_meets_provider_contract)
    exec(compile(ast.Module(body=[detector], type_ignores=[]), application.__file__, 'exec'), namespace)
    sections = {'confidence': _structural_confidence_fixture(owner=owner, trajectory=trajectory)}
    if scoped:
        sections['kpis'] = _structural_sections()['kpis']
    before = dict(sections)
    passed, broken = namespace['_validate_strategy_structure'](sections, 'ar')
    assert passed is expected
    assert ('confidence' not in broken) is expected
    if scoped:
        _, missing = namespace['_validate_strategy_structure'](dict(sections, kpis=''), 'ar')
        assert missing['kpis'] == 'canonical_provider_kpi_main_missing'
    assert sections == before


@pytest.mark.parametrize('key', ['pillars', 'gaps', 'kpis'])
def test_structural_contract_diagnostic_uses_actual_schema_without_content(
        structural_application, monkeypatch, key):
    sections, _ = _structural_deficient_source(key)
    original = dict(sections)
    candidate = '## قسم اختبار\n\nPRIVATE_PROVIDER_CELL_NEVER_LOG\n' + 'محتوى ناقص. ' * 30
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    with pytest.raises(structural_application.RepairError) as raised:
        _run_structural_repair(structural_application, sections, key, _contract_context())
    message = str(raised.value)
    assert f'rel32_provider_schema:{key}:missing_table' in message
    assert 'PRIVATE_PROVIDER_CELL_NEVER_LOG' not in message
    assert len(message) < 2000
    assert len(calls) == 1 and sections == original


def test_structural_contract_diagnostic_reports_kpi_model_category_only():
    from release_engine_v3.pr146_provider_contract import (
        provider_section_contract_defects, section_meets_provider_contract,
    )
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    sections = _structural_sections()
    text = sections['kpis'].replace('÷', 'عملية غير صالحة').replace('/', 'عملية غير صالحة').replace('×', 'عملية غير صالحة')
    assert not validate_provider_strategy_sections({'kpis': text}).get('kpis')
    assert not section_meets_provider_contract('kpis', text)
    codes = provider_section_contract_defects('kpis', text)
    assert 'kpi_row_schema_invalid' in codes
    assert all('عملية غير صالحة' not in code for code in codes)
    assert len(codes) <= 32


@pytest.mark.parametrize('old,new,reason', [
    ('**درجة الثقة:** 78%', '**درجة الثقة:** 90%', 'source_confidence_score_changed'),
    ('مستوى النضج الحالي تطويري', 'مستوى النضج الحالي مُدار', 'source_current_maturity_changed'),
])
def test_confidence_scalar_source_change_is_refused_before_assignment(
        structural_application, monkeypatch, old, new, reason):
    from release_engine_v3.document_quality_spec import check_risk_register_schema
    sections = {'confidence': _structural_confidence_fixture(trajectory=False)}
    original, calls = dict(sections), []
    candidate = _structural_confidence_fixture().replace(old, new)
    # These were genuine preservation gaps: all earlier admission checks pass.
    assert structural_application.validate_confidence_richness(
        {'confidence': candidate}, 'ar', generation_mode='consulting') == []
    assert check_risk_register_schema(candidate)[0] == []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    with pytest.raises(structural_application.RepairError, match=reason):
        _run_structural_repair(
            structural_application, sections, 'confidence', _contract_context())
    assert len(calls) == 1 and sections == original


@pytest.mark.parametrize('score', [0, 78, 100])
def test_confidence_scalar_source_preserved_with_new_target_projection(
        structural_application, monkeypatch, score):
    source = _structural_confidence_fixture(trajectory=False).replace('78%', f'{score}%')
    candidate = _structural_confidence_fixture().replace('78%', f'{score}%')
    sections, calls = {'confidence': source}, []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    assert _run_structural_repair(
        structural_application, sections, 'confidence', _contract_context())
    assert sections['confidence'] == candidate and len(calls) == 1
    assert 'استكمل فقرة مسار النضج فقط' in calls[0]
    assert 'مستوى النضج الحالي تطويري' in calls[0]
    assert source not in calls[0]


@pytest.mark.parametrize('case', [
    'missing-score', 'invalid-score', 'ambiguous-score',
    'missing-current', 'unrecognized-current', 'ambiguous-current',
])
def test_confidence_scalar_source_missing_or_unaccepted_fact_can_be_completed(
        structural_application, monkeypatch, case):
    source = _structural_confidence_fixture(trajectory=False)
    if case == 'missing-score':
        source = source.replace('**درجة الثقة:** 78%', '')
    elif case == 'invalid-score':
        source = source.replace('**درجة الثقة:** 78%', '**درجة الثقة:** 200%')
    elif case == 'ambiguous-score':
        source += '\n\nدرجة الثقة: 90%'
    elif case == 'missing-current':
        source = source.replace('مستوى النضج الحالي تطويري', 'لم يوثق تقييم نضج سابق')
    elif case == 'unrecognized-current':
        source = source.replace('مستوى النضج الحالي تطويري', 'مستوى النضج الحالي غير معروف')
    else:
        source += '\n\nمستوى النضج الحالي مُدار'
    candidate, calls = _structural_confidence_fixture(), []
    sections = {'confidence': source}
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or candidate)
    assert _run_structural_repair(
        structural_application, sections, 'confidence', _contract_context())
    assert len(calls) == 1 and sections['confidence'] == candidate


def test_governance_pillar_observed_heading_keeps_source_through_quality_and_export():
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine_v3.document_quality_spec import _evaluate_canonical_sections
    from release_engine_v3.pr146_provider_contract import (
        provider_pillar_contract_defects, section_meets_provider_contract,
    )
    sections = _contract_sections()
    first_title = 'حوكمة ونموذج التشغيل'
    observed = 'حوكمة الأمن السيبراني ونموذج التشغيل'
    source = sections['pillars'].replace(first_title, observed)
    assert source != sections['pillars']
    assert provider_pillar_contract_defects(source) == []
    assert section_meets_provider_contract('pillars', source)
    sections['pillars'] = source
    result = _evaluate_canonical_sections(sections)
    assert result['section_results']['strategic_pillars']['passed']
    assert check_missing_pillars(source, domain='cyber') == []
    assert sections['pillars'] == source

    # Narrative mentions cannot supply a missing heading family.
    missing = source.replace(observed, 'حوكمة الأمن السيبراني') + '\n' + observed
    assert 'pillar_required_title_missing:1' in provider_pillar_contract_defects(missing)
    assert not section_meets_provider_contract('pillars', missing)


def test_confidence_generation_stage_uses_complete_risk_contract(
        structural_application, monkeypatch):
    prompt, _ = _structural_api_prompt(
        structural_application, monkeypatch, _contract_context(), key='confidence')
    assert '4 مخاطر خاصة بوضع هذه المنظمة' not in prompt
    from release_engine_v3.pr146_maturity import MATURITY_CONDITION_CONTRACT_AR
    assert MATURITY_CONDITION_CONTRACT_AR in prompt
    assert '## 7. تقييم الثقة والمخاطر' in prompt
    assert '| خطة المعالجة | المالك |' in prompt
    assert 'بحد أدنى 6 صفوف' in prompt
    assert 'لا يتجاوز سجل المخاطر 8 صفوف' in prompt
    assert 'في خلية خطة المعالجة' in prompt
    assert '**درجة الثقة:** NN%' in prompt
    assert '12–24' in prompt


@pytest.mark.parametrize('changes,keep', [
    ({}, True),
    ({'generation_mode': 'drafting'}, False),
    ({'requested_frameworks': [], 'frameworks': ['nca_ecc', 'nca_dcc']}, False),
    ({'document_type': 'gap_assessment'}, False),
])
def test_pre_norm_confidence_preserves_provider_source_and_defers_missing_score(
        structural_application, changes, keep):
    app = structural_application
    context = _contract_context(**changes)
    # The live pre-norm step saw both score labels missing in a nonempty
    # section. Use synthetic accepted rows and a maturity fact only.
    source = _structural_confidence_fixture().replace('**درجة الثقة:** 78%', '').replace(
        'مبررات التقييم', 'أساس القرار')
    sections = _structural_sections()
    sections['confidence'] = source
    result = app._prcy66_presave_canonical_repair_pipeline(
        sections=sections, content='\n\n'.join(sections.values()), domain='cyber',
        lang='ar', selected_frameworks=context['frameworks'],
        request_context={'route_name': 'api_generate_strategy', 'payload': context},
        phase='pre_save_pre_norm', doc_subtype='technical',
        generation_mode=context['generation_mode'])
    if keep:
        assert result['sections']['confidence'] == source
        assert source in result['content']
        assert not result['cy65_diag']['repair_applied']
        assert app._pr146_confidence_contract_defects(source, 'ar', 'consulting')
    else:
        assert '76%' in result['sections']['confidence']


def test_missing_risk_control_family_identifies_only_affected_row_without_source(
        structural_application, monkeypatch):
    app = structural_application
    valid = _structural_confidence_fixture()
    third = next(line for line in valid.splitlines() if line.startswith('| 3 | خطر'))
    risk = 'استخدام حساب الموظف بعد مغادرته'
    plan = 'طلب إلغاء الحساب يوم المغادرة وفحص وقت الإغلاق مع رئيس القسم عند كل حالة'
    unlinked_row = f'| 3 | {risk} | متوسط | عالٍ | {plan} | رئيس القسم |'
    unlinked = valid.replace(third, unlinked_row)
    expected = 'risk_missing_control_family_row:3'
    defects = app._pr146_confidence_contract_defects(unlinked, 'ar', 'consulting')
    assert expected in defects and 'risk_missing_control_family' in defects
    assert risk not in ','.join(defects) and plan not in ','.join(defects)

    # Accepted risks elsewhere cannot supply evidence for this risk. A
    # substantive plan identifying the actual IAM control resolves this row.
    linked_plan = 'إلغاء الحساب في نظام إدارة الهوية IAM يوم المغادرة وفحص وقت الإغلاق أسبوعياً'
    linked = unlinked.replace(plan, linked_plan)
    assert app._pr146_confidence_contract_defects(linked, 'ar', 'consulting') == []
    source = {'confidence': valid.replace(third, '')}
    monkeypatch.setattr(app, 'generate_ai_content', lambda *a, **k: unlinked)
    with pytest.raises(app.RepairError, match=expected):
        _run_structural_repair(app, source, 'confidence', _contract_context())
    assert source == {'confidence': valid.replace(third, '')}
    monkeypatch.setattr(app, 'generate_ai_content', lambda *a, **k: linked)
    assert _run_structural_repair(app, source, 'confidence', _contract_context())
    assert source['confidence'] == linked


@pytest.mark.parametrize('mutation', [None, 'reuse-id', 'wrong-name', 'missing-guide', 'short-guide'])
def test_structural_completes_only_necessary_guides_for_four_gap_rows(
        structural_application, monkeypatch, mutation):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from tests.test_pr146_gap_guides import _main, _guide

    source, names = _main(4)
    source += '\n\nملاحظة مصدرية تخص الجهة.\n\n' + _guide('1', names['1'], steps=1)
    guides = [_guide(key, name) for key, name in names.items() if key != '1']
    if mutation == 'reuse-id':
        guides[0] = _guide('1', names['2'])
    if mutation == 'wrong-name':
        guides[0] = _guide('2', 'اسم مختلف')
    if mutation == 'missing-guide':
        guides = guides[1:]
    if mutation == 'short-guide':
        guides[0] = _guide('2', names['2'], steps=3)
    sections = {'gaps': source}
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or '\n\n'.join(guides))
    if mutation:
        with pytest.raises(structural_application.RepairError):
            _run_structural_repair(structural_application, sections, 'gaps', _contract_context())
        assert sections['gaps'] == source
    else:
        assert _run_structural_repair(structural_application, sections, 'gaps', _contract_context())
        result, accepted = inspect_gap_guides(sections['gaps']), inspect_gap_guides(source)
        assert result.complete and result.row_count == 4
        assert tuple(row.raw for row in result.rows) == tuple(row.raw for row in accepted.rows)
        assert result.valid_guide_blocks['1'] == accepted.valid_guide_blocks['1']
        assert 'ملاحظة مصدرية تخص الجهة.' in sections['gaps']
    assert calls and all('REQUESTED_GAPS_JSON' in prompt for prompt in calls)
    assert all('أرجع الإضافات فقط' not in prompt for prompt in calls)


def test_structural_kpi_repairs_missing_guides_when_all_main_rows_are_valid(
        structural_application, monkeypatch):
    sections = _structural_sections()
    full = sections['kpis']
    sections['kpis'] = full.split('### أدلة تقييم مؤشرات الأداء')[0].rstrip()
    from release_engine_v3.pr146_kpi_guides import GUIDE_HEADING
    import json
    heads = list(GUIDE_HEADING.finditer(full))
    blocks = {head.group('num_ar'): full[head.start():heads[i + 1].start()
              if i + 1 < len(heads) else len(full)].strip() for i, head in enumerate(heads)}
    calls = []

    def provider(prompt, **kwargs):
        calls.append(prompt)
        ids = [row['row_num'] for row in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        return '\n\n'.join(blocks[key] for key in ids)

    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    assert _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert sections['kpis'] == full and len(calls) == 3
    assert all('<existing_section>' not in prompt for prompt in calls)


@pytest.mark.parametrize('partial', [False, True])
def test_kpi_guides_only_repairs_observed_eight_of_twelve_in_one_call(
        structural_application, monkeypatch, partial):
    import json
    sections = _structural_sections()
    source, tail = sections['kpis'].split('#### دليل تقييم المؤشر رقم 9:', 1)
    reply = '#### دليل تقييم المؤشر رقم 9:' + tail
    if partial:
        # This source-specific note and each existing nonempty action cell
        # survive even though the provider supplies only the four pending guides.
        partial_guide = reply.split('#### دليل تقييم المؤشر رقم 10:')[0]
        partial_guide = partial_guide.split('| 3 | تحقق القياس 9-3')[0]
        partial_guide = partial_guide.replace('مالك القياس | دليل 9-2', '— | دليل 9-2')
        source += partial_guide + '\nملاحظة أصلية للمدقق.\n'
        reply = '### أدلة تقييم مؤشرات الأداء\n\n' + reply.replace(
            '\n\n#### دليل', '\n\n---\n\n#### دليل')
    sections['kpis'] = source
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or reply)
    assert _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert len(calls) == 1
    requested = json.loads(calls[0].split('REQUESTED_KPI_GUIDES_JSON:\n')[1])
    assert [entry['row_num'] for entry in requested] == ['9', '10', '11', '12']
    assert 'تحقق القياس 2-1' not in calls[0] and '<existing_section>' not in calls[0]
    assert sections['kpis'].startswith(source.split('#### دليل تقييم المؤشر رقم 9:')[0])
    if partial:
        assert 'ملاحظة أصلية للمدقق.' in sections['kpis']
        assert '| 2 | تحقق القياس 9-2 | سجل الخدمة | مالك القياس | دليل 9-2 |' in sections['kpis']
    assert structural_application._pr146_kpi_guides_complete(sections['kpis'], 'ar')


def test_kpi_guides_only_keeps_middle_guide_and_recovers_truncated_row(
        structural_application, monkeypatch):
    sections = _structural_sections()
    full = sections['kpis']
    first = full.index('#### دليل تقييم المؤشر رقم 9:')
    next_guide = full.index('#### دليل تقييم المؤشر رقم 10:')
    end = full.index('#### دليل تقييم المؤشر رقم 11:')
    response = full[first:next_guide].rstrip() + '\n\n' + full[end:]
    middle = full[next_guide:end]
    partial = full[first:next_guide].split('| 3 | تحقق القياس 9-3')[0] + '| 3 | تحقق القياس 9-3'
    sections['kpis'] = full[:first] + partial + '\n\n' + middle
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or response)
    assert _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert len(calls) == 1 and 'تحقق القياس 10-1' not in calls[0] and middle in sections['kpis']
    assert '| 3 | تحقق القياس 9-3 | سجل الخدمة | مالك القياس | دليل 9-3 |' in sections['kpis']
    assert structural_application._pr146_kpi_guides_complete(sections['kpis'], 'ar')


@pytest.mark.parametrize('defect', ['unknown', 'wrong-name', 'duplicate', 'missing',
                                    'extra-existing', 'wrong-formula', 'incomplete', 'changed-action',
                                    'foreign-table'])
def test_kpi_guides_only_rejects_unbound_or_incomplete_provider_changes(
        structural_application, monkeypatch, defect):
    sections = _structural_sections()
    whole = sections['kpis']
    start = whole.index('#### دليل تقييم المؤشر رقم 9:')
    reply = whole[start:]
    source = whole[:start] + reply.split('| 2 | تحقق القياس 9-2')[0]
    sections['kpis'] = source
    if defect == 'unknown':
        reply = reply.replace('رقم 9:', 'رقم 99:', 1)
    elif defect == 'wrong-name':
        reply = reply.replace('رقم 9: ', 'رقم 9: مختلف ', 1)
    elif defect == 'duplicate':
        reply += '\n' + reply.split('#### دليل تقييم المؤشر رقم 10:')[0]
    elif defect == 'missing':
        reply = reply.split('#### دليل تقييم المؤشر رقم 12:')[0]
    elif defect == 'extra-existing':
        reply = whole[whole.index('#### دليل تقييم المؤشر رقم 8:'):]
    elif defect == 'wrong-formula':
        reply = reply.replace('**الصيغة:**', '**الصيغة:** لا تتطابق ', 1)
    elif defect == 'incomplete':
        reply = reply.replace('مالك القياس | دليل 9-2', '— | دليل 9-2', 1)
    elif defect == 'changed-action':
        reply = reply.replace('تحقق القياس 9-1','إجراء غير معتمد للمؤشر التاسع',1)
    else:
        reply += '\n\n| # | وصف مختلف |\n|---|---|\n| 1 | دخيل |'
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kwargs: calls.append(prompt) or reply)
    with pytest.raises(structural_application.RepairError):
        _run_structural_repair(structural_application, sections, 'kpis', _contract_context())
    assert len(calls) == 1 and sections['kpis'] == source


def test_provider_kpi_contract_binds_duplicate_check_to_typed_main_table():
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    original = _structural_sections()['kpis']
    _, rows, _ = _canonicalize_provider_tables(original, 'kpi_main', lang='ar')
    first = rows[0][1]['indicator']
    second = rows[1][1]['indicator']
    # A preliminary note that resembles the legacy detector's first header
    # must neither create false duplicates nor hide duplicates in the main table.
    note = '| # | وصف الملاحظة |\n|---|---|\n| 1 | MTTD |\n| 2 | MTTD |\n\n'
    assert 'kpi_duplicate_metric_labels' not in provider_section_contract_defects('kpis', note + original)
    defects = provider_section_contract_defects('kpis', note + original.replace(second, first))
    assert 'kpi_duplicate_metric_labels' in defects
    assert any(code.startswith('kpi_duplicate_family:') for code in defects)
    assert all(first not in code for code in defects)


def test_kpi_framework_qualification_preserves_distinct_measurements():
    from release_engine.kpi_model import resolve_kpi_canonical_family
    assert resolve_kpi_canonical_family('تغطية تشفير السجلات وفق DCC') == 'encryption'
    assert resolve_kpi_canonical_family('تغطية تصنيف السجلات وفق DCC') == 'data_classification'
    assert resolve_kpi_canonical_family('امتثال ضوابط DCC') == 'compliance'
    assert resolve_kpi_canonical_family('تطبيق ضوابط ECC') == 'compliance'
    assert resolve_kpi_canonical_family('تغطية تشفير النسخ وفق ECC') == 'encryption'

@pytest.mark.parametrize('key', ['gaps', 'kpis'])
def test_scoped_api_does_not_insert_template_guides_before_structural_repair(
        structural_application, monkeypatch, key):
    import re
    from tests.test_pr146_gap_guides import _main
    if key == 'gaps':
        source, _ = _main(4)
    else:
        source = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء')[0].rstrip()
    prompt, calls = _structural_api_prompt(
        structural_application, monkeypatch, _contract_context(), key, source)
    assert len([entry for entry in calls if entry[0] == key]) == 1
    if key == 'kpis':
        import json
        from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
        _, rows, _ = _canonicalize_provider_tables(source, 'kpi_main', lang='ar', preserve_row_numbers=True)
        assert json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1]) == [row for _, row in rows[:4]]
        return
    import json
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    fields = json.loads(prompt.split('REQUESTED_GAPS_JSON:\n', 1)[1])
    rows = inspect_gap_guides(source).rows
    assert [str(field['gap_id']) for field in fields] == [row.gap_id for row in rows]
    assert [field['description'] for field in fields] == [row.cells[2] for row in rows]
    assert not re.search(r'^#### دليل (?:تقييم|تنفيذ|تطبيق|معالجة)', prompt, re.M)
    assert 'أرجع الإضافات فقط' not in prompt

@pytest.mark.parametrize('prose,missing', [
    ('تتابع الجهة NCA ECC وNCA DCC وNCA CCC.', []),
    ('تعتمد الضوابط الأساسية للأمن السيبراني وضوابط الأمن السيبراني للبيانات '
     'وضوابط الأمن السيبراني للحوسبة السحابية.', []),
    ('تتابع الجهة ECC وdcc وnca_ccc.', []),
    ('تتابع الجهة NCA ECC وNCA DCC وNCA CSCC.', ['nca_ccc']),
    ('تتابع الجهة NCA ECC وNCA DCC وNCA CCCX.', ['nca_ccc']),
    ('تتابع الجهة NCA دون تحديد مجموعة ضوابط.', ['nca_ecc', 'nca_dcc', 'nca_ccc']),
])
def test_environment_fail_closed_matches_selected_control_sets_by_identity(
        structural_application, capsys, prose, missing):
    selected = ['nca_ecc', 'nca_dcc', 'nca_ccc']
    sections = {'environment': '## 3. البيئة التنظيمية\n\n' + prose}
    defects = structural_application.validate_strategy_fail_closed(
        sections, 'ar', {'frameworks': selected})
    matching = [defect for defect in defects if defect[0] == 'environment_missing_framework_reference']
    assert bool(matching) == bool(missing)
    assert structural_application._compute_missing_framework_references_in_env(prose, selected) == missing
    log = capsys.readouterr().out
    assert 'env_framework_validation' in log and f'missing={missing}' in log
    assert 'NCA ECC' in log and 'NCA DCC' in log and 'NCA CCC' in log


def test_environment_duplicate_spellings_of_same_selected_control_do_not_compete(structural_application):
    selected = ['nca_ccc', 'NCA CCC (Cloud Cybersecurity Controls)', 'nca_cscc']
    check = structural_application._compute_missing_framework_references_in_env
    assert check('الالتزام بضوابط NCA CCC وNCA CSCC.', selected) == []
    assert check('الالتزام بضوابط NCA CCC.', selected) == ['nca_cscc']


@pytest.mark.parametrize('variant', ['named-header', 'markdown-id', 'risk-id'])
def test_bound_confidence_risks_survive_all_richness_checks_without_repair(
        structural_application, variant):
    """Independent canonical and DQS validation succeeded in the live failure."""
    import re
    from release_engine_v3.document_quality_spec import check_risk_register_schema
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    app = structural_application
    source = _structural_confidence_fixture()
    if variant == 'named-header':
        source = source.replace('| # | المخاطر |', '| م | وصف المخاطر |')
    else:
        def label(match):
            number = match.group(1)
            identifier = '**' + number + '**' if variant == 'markdown-id' else 'R-' + number.zfill(2)
            return '| ' + identifier + ' | خطر الخدمة'
        source = re.sub(r'^\| (\d+) \| خطر الخدمة', label, source, flags=re.M)
    _, bound, errors = _canonicalize_provider_tables(source, 'risk_register', lang='ar')
    assert not errors and len(bound) == 6
    assert not check_risk_register_schema(source)[0]
    assert app._count_risk_rows_with_mitigation(source) == len(bound)
    sections = {'confidence': source}
    assert not app._pr146_confidence_contract_defects(source, 'ar', 'consulting')
    assert not any(code == 'risk_register_empty' for code, _ in
                   app.validate_arabic_strategy_semantic_richness(sections, 'ar', generation_mode='consulting'))
    assert not _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert sections['confidence'] == source


def test_structural_repair_cannot_replace_bound_risk_facts_under_source_header(
        structural_application, monkeypatch):
    app = structural_application
    source = _structural_confidence_fixture(trajectory=False).replace(
        '| # | المخاطر |', '| م | وصف المخاطر |')
    candidate = _structural_confidence_fixture().replace('خطر الخدمة 3', 'خطر مختلف')
    assert not app._pr146_confidence_contract_defects(candidate, 'ar', 'consulting')
    monkeypatch.setattr(app, 'generate_ai_content', lambda *a, **kwargs: candidate)
    sections = {'confidence': source}
    with pytest.raises(app.RepairError, match='source_rows_removed_or_changed'):
        _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert sections == {'confidence': source}


@pytest.mark.parametrize('mutation,expected', [
    ('invalid-id', 0), ('blank-treatment', 0), ('other-table', 0),
    ('short', 5), ('over-limit', 9),
])
def test_bound_risk_counter_keeps_incomplete_or_unrelated_source_blocked(
        structural_application, mutation, expected):
    import re
    app = structural_application
    source = _structural_confidence_fixture().replace('| # | المخاطر |', '| م | وصف المخاطر |')
    rows = [line for line in source.splitlines() if re.match(r'^\| \d+ \| خطر', line)]
    if mutation == 'invalid-id':
        source = re.sub(r'^\| \d+ \| خطر', '| R-000 | خطر', source, flags=re.M)
    elif mutation == 'blank-treatment':
        for row in rows:
            cells = row.split('|')
            cells[5] = ' يُحدد لاحقاً '
            source = source.replace(row, '|'.join(cells))
    elif mutation == 'other-table':
        source = source.replace('| وصف المخاطر |', '| نطاق الخدمة |')
    elif mutation == 'short':
        source = source.replace(rows[-1], '')
    else:
        source = source.replace(rows[-1], rows[-1] + '\n' + '\n'.join(
            rows[-1].replace('6', str(number)) for number in (7, 8, 9)))
    assert app._count_risk_rows_with_mitigation(source) == expected
    defects = app._pr146_confidence_contract_defects(source, 'ar', 'consulting')
    assert defects
    if mutation in ('invalid-id', 'blank-treatment'):
        assert 'risk_schema_rows:6' in defects and 'risk_rows_with_mitigation:0' in defects
    if mutation in ('short', 'over-limit'):
        assert 'risk_count_invalid' in defects


@pytest.mark.parametrize('weighted', [False, True])
def test_owned_confidence_preserves_all_source_and_replaces_compiler_defaults(weighted):
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument, ConfidenceFactorRow
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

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
    from copy import deepcopy
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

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


def test_freeze_binds_original_kpi_guide_cells_and_risks_to_owned_source():
    from release_engine_v3.canonical_document import build_final_document_artifact
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, create_source_traceability_reference
    from release_engine_v3.pr146_kpi_guides import accepted_guide_tables

    source = _structural_sections()
    guides = accepted_guide_tables(source['kpis'], 'ar')
    assert len(guides) == 12 and len(guides[-1]['rows']) == 4
    original_confidence = _structural_confidence_fixture()
    context = _contract_context()
    reference = create_source_traceability_reference(
        source['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting', requested_frameworks=context['frameworks'])
    evidence = {'kpis': source['kpis'], 'confidence': original_confidence}
    primary = dict(source)
    primary['kpis'] = source['kpis'].split('### أدلة تقييم مؤشرات الأداء')[0]
    artifact = build_final_document_artifact({
        'sections': primary, 'domain': 'cyber', 'lang': 'ar',
        'selected_frameworks': context['frameworks'],
        '_rel32_backend': {'provider_strategy_sections': primary, 'provider_evidence_sources': evidence,
                           REFERENCE_KEY: reference, 'selected_frameworks': context['frameworks']},
    }, freeze=True)
    assert set(artifact.quality_results['provider_evidence_sections']) == {'kpi_guides', 'confidence'}
    assert artifact.legacy_sections['confidence'] == original_confidence
    assert artifact.canonical_sections['confidence_risk'].narrative == original_confidence
    for guide in guides:
        assert guide['markdown'] in artifact.legacy_sections['kpis']
        assert guide['markdown'] in artifact.canonical_sections['kpi_kri'].narrative
        assert guide['markdown'] in artifact.final_markdown_view


@pytest.mark.parametrize('mutation', ['incomplete', 'duplicate', 'formula', 'unbound', 'placeholder'])
def test_guide_freeze_refuses_unbound_or_incomplete_evidence(mutation):
    from release_engine_v3.pr146_kpi_guides import accepted_guide_tables
    kpis = _structural_sections()['kpis']
    if mutation == 'incomplete':
        kpis = kpis.split('#### دليل تقييم المؤشر رقم 12')[0]
    elif mutation == 'duplicate':
        kpis += '\n' + kpis[kpis.index('#### دليل تقييم المؤشر رقم 12'):]
    elif mutation == 'formula':
        kpis = kpis.replace('**الصيغة:** ', '**الصيغة:** مختلف ', 1)
    elif mutation == 'unbound':
        kpis = kpis.replace('#### دليل تقييم المؤشر رقم 1: ', '#### دليل تقييم المؤشر رقم 1: مختلف ', 1)
    else:
        kpis = kpis.replace('تحقق القياس 1-1', 'TBD', 1)
    assert accepted_guide_tables(kpis, 'ar') == []

def test_scoped_kpi_rebuild_retains_complete_source_schema(structural_application):
    application = structural_application
    from release_engine_v3.pr146_kpi_guides import accepted_guide_tables
    source = _structural_sections()['kpis']
    sections = {'kpis': source}
    result = application.rebuild_canonical_kpi_section(
        sections, 'ar', 'cyber', ['ECC', 'DCC', 'CCC'], preserve_provider=True)
    assert result['rebuilt'] is False and sections['kpis'] == source
    assert not application.cleanup_subheading_residue(sections, 'ar')
    assert sections['kpis'] == source
    orphan = {'kpis': source + '\n\n### أدلة تقييم مؤشرات الأداء\n'}
    assert application.cleanup_subheading_residue(orphan, 'ar')
    assert orphan['kpis'].strip() == source.strip()
    assert len(accepted_guide_tables(sections['kpis'], 'ar')) == 12
    ctx = _contract_context()
    for _ in range(2):
        application.rebuild_canonical_kpi_section(
            sections, 'ar', 'cyber', ctx['frameworks'], preserve_provider=True)
        assert application.synthesize_kpi_depth(
            sections, 'ar', domain='cyber', fw_short=ctx['frameworks'],
            generation_mode='consulting', request_context=ctx) == 0
        assert sections['kpis'] == source

    sections['kpis'] = source.replace('تحقق القياس 1-1', 'TBD')
    assert application.rebuild_canonical_kpi_section(
        sections, 'ar', 'cyber', ['ECC', 'DCC', 'CCC'], preserve_provider=True)['rebuilt']

@pytest.mark.parametrize('case', ['two-missing', 'two-batches', 'partial', 'changed-cell',
                                  'duplicate-step', 'wrong-name', 'wrong-id', 'failed-last',
                                  'spent-budget', 'duplicate-source'])
def test_structural_gap_slot_uses_only_bound_guide_batches(
        structural_application, monkeypatch, case):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from tests.test_pr146_gap_guides_integration import _gap_specs, _guide, _requested, _table

    specs = _gap_specs(ids=range(10, 150, 10))[:12]
    keys = ('gap_id', 'gap_name', 'description', 'priority', 'status')
    main = _table(['#', 'الفجوة', 'الوصف', 'الأولوية', 'الحالة'],
                  [[spec[k] for k in keys] for spec in specs])
    wanted = ({row['gap_id'] for row in specs[4:]} if case in ('two-batches', 'failed-last') else
              {specs[3]['gap_id'], specs[10]['gap_id']})
    first_pending = next(spec for spec in specs if spec['gap_id'] in wanted)
    partial = case in ('partial', 'changed-cell', 'duplicate-step', 'duplicate-source')
    accepted = [_guide(spec) for spec in specs if spec['gap_id'] not in wanted]
    source = '## 4. تحليل الفجوات\n\n' + main + '\n\n' + '\n\n'.join(accepted)
    if partial:
        original = _guide(first_pending, steps=2).replace(
            'الأسبوع 2 من الربع الأول', '—')
        if case == 'duplicate-source':
            original = original.replace('| 2 |', '| 1 |')
        source += '\n\n' + original.replace('\n\n', '\n\nملاحظة مصدرية مميزة.\n\n', 1)
    sections = {'gaps': source}
    calls = []
    def respond(prompt, **kwargs):
        manifest = _requested(prompt)
        calls.append([row['gap_id'] for row in manifest])
        if partial and first_pending['gap_id'] in calls[-1]:
            assert 'ملاحظة مصدرية' in next(r for r in manifest if r['gap_id']==first_pending['gap_id'])['existing_guide']
        reply = '\n\n'.join(_guide(row) for row in manifest)
        if case == 'changed-cell':
            reply = reply.replace('مالك الضبط السحابي', 'مالك مختلف', 1)
        elif case == 'duplicate-step':
            reply = reply.replace('| 2 |', '| 1 |', 1)
        elif case == 'wrong-name':
            reply = reply.replace(manifest[0]['gap_name'], 'اسم بديل', 1)
        elif case == 'wrong-id':
            reply = reply.replace('رقم ' + manifest[0]['gap_id'] + ':', 'رقم 999:', 1)
        elif case == 'failed-last' and len(calls) == 2:
            raise RuntimeError('provider unavailable')
        return reply
    monkeypatch.setattr(structural_application, 'generate_ai_content', respond)
    ctx = _contract_context()
    ctx['_pr146_gap_guide_state'] = {'calls_used': 4 if case == 'spent-budget' else 0}
    if case in ('two-missing', 'two-batches', 'partial'):
        assert _run_structural_repair(structural_application, sections, 'gaps', ctx)
        restored = inspect_gap_guides(sections['gaps'])
        assert restored.complete and restored.row_count == 12
        assert main in sections['gaps'] and all(guide in sections['gaps'] for guide in accepted)
        assert [i for group in calls for i in group] == [s['gap_id'] for s in specs if s['gap_id'] in wanted]
        if partial:
            assert 'ملاحظة مصدرية مميزة.' in sections['gaps']
            assert 'الأسبوع 2 من الربع الأول' in restored.valid_guide_blocks[first_pending['gap_id']]
        assert not _run_structural_repair(structural_application, sections, 'gaps', ctx)
    else:
        with pytest.raises(structural_application.RepairError):
            _run_structural_repair(structural_application, sections, 'gaps', ctx)
        assert sections['gaps'] == source
        assert 'accepted_guide_blocks' not in ctx['_pr146_gap_guide_state']
    assert len(calls) == (0 if case in ('spent-budget', 'duplicate-source') else
                          2 if case in ('two-batches', 'failed-last') else 1)
    assert ctx['_pr146_gap_guide_state']['calls_used'] == (4 if case == 'spent-budget' else len(calls))


def test_structural_gap_quota_refusal_on_followup_batch_is_terminal(
        structural_application, monkeypatch):
    from tests.test_pr146_gap_guides_integration import _gap_specs, _guide, _requested, _table

    application = structural_application
    specs = _gap_specs()[:12]
    main = _table(['#', 'الفجوة', 'الوصف', 'الأولوية', 'الحالة'],
                  [list(row.values()) for row in specs])
    source = '## 4. تحليل الفجوات\n\n' + main + '\n\n' + '\n\n'.join(
        _guide(row) for row in specs[:4])
    sections = {'gaps': source}
    quota = application.TokenQuotaExceededError(100, 100, 'ar')
    batches = []

    def respond(prompt, **kwargs):
        batch = _requested(prompt)
        batches.append([row['gap_id'] for row in batch])
        if len(batches) == 2:
            raise quota
        return '\n\n'.join(_guide(row) for row in batch)

    monkeypatch.setattr(application, 'generate_ai_content', respond)
    context = _contract_context()
    with pytest.raises(application.TokenQuotaExceededError) as refusal:
        _run_structural_repair(application, sections, 'gaps', context)

    assert refusal.value is quota
    assert batches == [[row['gap_id'] for row in specs[4:8]],
                       [row['gap_id'] for row in specs[8:12]]]
    assert sections == {'gaps': source}
    assert context['_pr146_gap_guide_state'] == {'calls_used': 2}


def _single_unlinked_risk():
    risk = 'استخدام حساب الموظف بعد مغادرته'
    treatment = 'طلب إلغاء الحساب يوم المغادرة وفحص وقت الإغلاق مع رئيس القسم عند كل حالة'
    row = f'| R-٤٢ | {risk} | متوسط | عالٍ |  {treatment}   | رئيس القسم |'
    text = _structural_confidence_fixture().replace(
        '\n\n**مسار تطور النضج:', '\n' + row + '\n\n**مسار تطور النضج:').replace('\n', '\r\n')
    action = 'يربط إجراء إدارة الهوية كل طلب إلغاء الحساب بأمر إنهاء الخدمة ويثبت المالك تاريخ سحب الوصول'
    evidence = 'كشف طلبات إنهاء الخدمة المطابقة مع أوقات تعطيل الحسابات'
    reply = f'| R-٤٢ | {risk} | إدارة الهوية | {action} | {evidence} |'
    suffix = f' — إدارة الهوية: {action}. دليل التحقق: {evidence}'
    return text, treatment, reply, suffix


def test_single_risk_control_completion_survives_binding_without_rewriting_source(
        structural_application, monkeypatch):
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
    source, treatment, reply, suffix = _single_unlinked_risk()
    app = structural_application
    assert set(app._pr146_confidence_contract_defects(source, 'ar', 'consulting')) == {
        'risk_missing_control_family', 'risk_missing_control_family_row:7'}
    sections = {'confidence': source, 'vision': 'untouched'}
    prompts = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: prompts.append(prompt) or reply)
    assert _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert len(prompts) == 1 and treatment in prompts[0] and 'R-٤٢' in prompts[0]
    assert 'متابعة أدلة الخدمة 1' not in prompts[0] and '78%' not in prompts[0]
    expected = source.replace(treatment + '   |', treatment + suffix + '   |')
    assert sections == {'confidence': expected, 'vision': 'untouched'}
    assert app._pr146_confidence_contract_defects(expected, 'ar', 'consulting') == []
    doc = CanonicalStrategyDocument()
    assert bind_provider_confidence(expected, 'ar', doc) == expected
    assert doc.confidence_score == '78%' and len(doc.metadata['provider_critical_success_factors']) == 5
    row = doc.risk_register[6]
    assert (row.number, row.treatment, row.owner, row.theme) == (
        'R-٤٢', treatment + suffix, 'رئيس القسم', 'iam')
    assert not _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert len(prompts) == 1


@pytest.mark.parametrize('bad', [
    'ordinal', 'wrong-name', 'rewrite', 'extra-row', 'unrecognized', 'framework-only',
    'unrelated', 'empty-evidence', 'generic-evidence', 'unlinked-evidence', 'family-mismatch',
    'duplicate-id',
])
def test_single_risk_control_completion_refuses_unbound_or_unsupported_evidence(
        structural_application, monkeypatch, bad):
    source, _, reply, _ = _single_unlinked_risk()
    cells = [cell.strip() for cell in reply.strip('|').split('|')]
    if bad == 'ordinal':
        cells[0] = '7'
    elif bad == 'wrong-name':
        cells[1] = 'خطر آخر'
    elif bad == 'unrecognized':
        cells[2] = 'عائلة افتراضية'
    elif bad == 'framework-only':
        cells[2] = 'NCA ECC'
    elif bad == 'unrelated':
        cells[3] = 'يفحص المهندس نواتج التدقيق ربع السنوي ويعالج جميع الانحرافات فوراً'
    elif bad == 'empty-evidence':
        cells[4] = 'TBD'
    elif bad == 'generic-evidence':
        cells[4] = 'نوع الدليل غير محدد في هذه المرحلة'
    elif bad == 'unlinked-evidence':
        cells[4] = 'يحتفظ بالوثيقة المناسبة لكل حالة'
    elif bad == 'family-mismatch':
        cells[4] += ' ضمن استثناءات نظام الرصد SOC'
    elif bad == 'duplicate-id':
        source = source.replace('| 1 | خطر الخدمة 1', '| 42 | خطر الخدمة 1')
    answer = '| ' + ' | '.join(cells) + ' |'
    if bad == 'rewrite':
        answer = source.replace('78%', '83%').replace('متابعة أدلة الخدمة 1', 'عامل مختلف')
    elif bad == 'extra-row':
        answer += '\n' + answer
    sections, calls = {'confidence': source}, []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kw: calls.append(prompt) or answer)
    with pytest.raises(structural_application.RepairError, match='risk_control_'):
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections == {'confidence': source} and len(calls) == (0 if bad == 'duplicate-id' else 1)


def test_api_routes_single_risk_defect_to_one_source_row(structural_application, monkeypatch):
    source, treatment, _, _ = _single_unlinked_risk()
    # The real provider adapter cleans its answer before routing. CRLF documents
    # must still contain their original complete six-column risk register.
    cleaned = structural_application.clean_ai_response(source)
    assert cleaned == source
    prompt, calls = _structural_api_prompt(
        structural_application, monkeypatch, _contract_context(), key='confidence', source=cleaned)
    assert len([key for key, _ in calls if key == 'confidence']) == 1
    assert treatment in prompt and 'R-٤٢' in prompt and 'عائلة الضوابط' in prompt
    assert 'متابعة أدلة الخدمة 1' not in prompt and 'مبررات التقييم' not in prompt


def _projection_reply(level='الثالث', horizon='١٨ شهراً'):
    return (f'مستوى النضج المستهدف هو المستوى {level} خلال {horizon}. '
            'يتحقق الانتقال بشرط اجتياز اختبار استعادة الخدمة وتوثيق نتائجه في سجل المراجعة المعتمد.')


@pytest.mark.parametrize('horizon', [
    '١٨ شهراً', '۱۸ شهرًا', 'ثمانية عشر شهراً', 'عام ونصف', '١٢ إلى ٢٤ شهراً',
    'الأشهر الثمانية عشر المقبلة', 'سنتين', 'من ١٢ شهراً إلى ٢٤ شهراً',
])
def test_qualified_arabic_projection_recognizes_local_levels_horizons_and_evidence(
        structural_application, horizon):
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
    text = _structural_confidence_fixture(trajectory=False)
    text += (f'\n\nينتقل النضج من المستوى الثاني إلى الثالث خلال {horizon}. '
             'يتم التحقق من التقدم بمراجعة نتائج اختبار استعادة الخدمة وتوقيت استئناف الخدمات.')
    sections = {'confidence': text}
    assert not structural_application._pr146_confidence_contract_defects(text, 'ar', 'consulting')
    assert not _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    doc = CanonicalStrategyDocument()
    assert bind_provider_confidence(text, 'ar', doc) == text
    assert doc.confidence_score == '78%' and len(doc.risk_register) == 6


@pytest.mark.parametrize('addition', [
    'خلال ١٨ شهراً.', 'مستوى النضج المستهدف.', 'المستوى المستهدف الثالث خلال ١٨ شهراً.',
    'المستوى المستهدف الثالث خلال ١٨ شهراً بشرط وجود دليل مناسب يثبت هذا الأمر.',
    _projection_reply(horizon='٣٦ شهراً'), _projection_reply(horizon='٦ أشهر'),
    _projection_reply(horizon='عامين ونصف'), _projection_reply(horizon='١٨ شهراً إلى ٣٠ شهراً'),
    _projection_reply(level='الأول'), _projection_reply(level='الثاني'),
    'المستوى المستهدف الثالث خلال ١٨ شهراً بشرط مراجعة تقرير المشتريات الزراعية واعتماد حصاد الحقول.',
    _projection_reply() + ' درجة الثقة الحالية ٨٤٪.',
    _projection_reply() + '\n| خطة | غير مصرح بها |',
])
def test_projection_refuses_unverified_or_conflicting_supplement(
        structural_application, monkeypatch, addition):
    app = structural_application
    before = _structural_confidence_fixture(trajectory=False)
    sections, calls = {'confidence': before}, []
    monkeypatch.setattr(app, 'generate_ai_content',
                        lambda prompt, **kw: calls.append(prompt) or addition)
    with pytest.raises(app.RepairError):
        _run_structural_repair(app, sections, 'confidence', _contract_context())
    assert sections == {'confidence': before} and len(calls) == 1


@pytest.mark.parametrize('reply,accepted', [
    (_projection_reply(level='الرابع', horizon='٢٤ شهراً'), True),
    (_projection_reply(level='الثالث', horizon='٢٤ شهراً'), False),
    (_projection_reply(level='الرابع', horizon='عام ونصف'), False),
    ('مستوى النضج الحالي هو الأول. ' + _projection_reply(level='الرابع', horizon='عامين'), False),
])
def test_projection_append_preserves_authentic_partial_target_and_equivalent_time(
        structural_application, monkeypatch, reply, accepted):
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    app = structural_application
    before = (_structural_confidence_fixture(trajectory=False) +
              '\n\nالنضج المستهدف هو المستوى ٤ بنهاية السنة الثانية.')
    sections, prompts = {'confidence': before}, []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: prompts.append(prompt) or reply)
    if accepted:
        assert _run_structural_repair(app, sections, 'confidence', _contract_context())
        assert sections['confidence'] == before + '\n\n' + reply
        doc = CanonicalStrategyDocument()
        assert bind_provider_confidence(sections['confidence'], 'ar', doc) == sections['confidence']
        assert doc.confidence_score == '78%' and len(doc.risk_register) == 6
        assert not _run_structural_repair(app, sections, 'confidence', _contract_context())
    else:
        with pytest.raises(app.RepairError):
            _run_structural_repair(app, sections, 'confidence', _contract_context())
        assert sections['confidence'] == before
    assert len(prompts) == 1 and 'النضج المستهدف هو المستوى ٤' in prompts[0]


@pytest.mark.parametrize('fail', [None, 'risk', 'projection', 'quota'])
def test_single_risk_and_projection_share_two_atomic_source_bound_repairs(
        structural_application, monkeypatch, fail):
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    app = structural_application
    source, treatment, risk, suffix = _single_unlinked_risk()
    source = source.split('\r\n\r\n**مسار تطور النضج:')[0]
    sections, prompts = {'confidence': source}, []
    def provider(prompt, **kwargs):
        prompts.append(prompt)
        if len(prompts) == 1:
            return risk if fail != 'risk' else risk.replace('R-٤٢', '7')
        if fail == 'quota':
            raise app.TokenQuotaExceededError(100, 100)
        return _projection_reply() if fail != 'projection' else 'هدف زمني فقط خلال ثمانية عشر شهراً.'
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    if fail:
        with pytest.raises(app.TokenQuotaExceededError if fail == 'quota' else app.RepairError):
            _run_structural_repair(app, sections, 'confidence', _contract_context())
        assert sections == {'confidence': source}
    else:
        assert _run_structural_repair(app, sections, 'confidence', _contract_context())
        repaired = source.replace(treatment, treatment + suffix) + '\r\n\r\n' + _projection_reply()
        assert sections['confidence'] == repaired
        doc = CanonicalStrategyDocument()
        assert bind_provider_confidence(repaired, 'ar', doc) == repaired
        assert doc.risk_register[-1].number == 'R-٤٢' and doc.confidence_score == '78%'
    assert len(prompts) == (1 if fail == 'risk' else 2)


def test_real_api_selects_projection_only_with_current_facts_but_no_target(
        structural_application, monkeypatch):
    source = _structural_confidence_fixture(trajectory=False)
    prompt, calls = _structural_api_prompt(
        structural_application, monkeypatch, _contract_context(), key='confidence', source=source)
    assert len([key for key, _ in calls if key == 'confidence']) == 1
    assert 'استكمل فقرة مسار النضج فقط' in prompt and 'مستوى النضج الحالي تطويري' in prompt
    assert 'عامل نجاح 5' not in prompt and '| #' not in prompt


def test_maturity_date_elsewhere_or_unknown_declared_target_cannot_be_borrowed(
        structural_application, monkeypatch):
    from release_engine_v3.pr146_maturity import projection_facts

    source = _structural_confidence_fixture(trajectory=False)
    unrelated = ('مستوى النضج المستهدف الثالث. يراجع المقاول المخزون خلال ١٨ شهراً '
                 'بشرط مراجعة نتائج اختبار استعادة الخدمة وتوثيقها في السجل.')
    assert not projection_facts(source + '\n\n' + unrelated).complete
    numeric = ('مستوى النضج الحالي ٢٫٥. مستوى النضج المستهدف ٣٫٥. '
               'وذلك خلال ١٨ شهراً بشرط اجتياز اختبار استعادة الخدمة وتسجيل نتائجه المعتمدة.')
    assert projection_facts(numeric).complete
    sections = {'confidence': source + '\n\nالمستوى المستهدف متقدم.'}
    before = dict(sections)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: _projection_reply())
    with pytest.raises(structural_application.RepairError, match='source_target_unbound'):
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections == before


def _bounded_maturity_reply(**changes):
    import json
    obj = {'target_level': 3, 'horizon_months': [18, 18], 'intent': 'interim',
           'evidence_ref': 'risk:1',
           'verification_condition': 'اجتياز اختبار استعادة الخدمة وتوثيق نتائجه في سجل المراجعة المعتمد'}
    return json.dumps(dict(obj, **changes), ensure_ascii=False)


def test_bounded_maturity_reaches_provider_with_json_system_contract(monkeypatch, tmp_path):
    import socket
    monkeypatch.setattr(socket.socket, 'connect', lambda *a, **kw: pytest.fail('Unexpected network call'))
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
    monkeypatch.setenv('DATABASE_PATH', str(tmp_path / 'dispatch.sqlite'))
    monkeypatch.setenv('ADMIN_PASSWORD', secrets.token_urlsafe(32))
    monkeypatch.setenv('SECRET_KEY', secrets.token_urlsafe(32))
    import app as application
    source = _structural_confidence_fixture(trajectory=False)
    sections, calls = {'confidence': source}, []
    monkeypatch.setattr(application, 'get_ai_provider', lambda task_type: 'anthropic')

    def provider(system, prompt, language):
        calls.append((system, prompt))
        assert language == 'ar' and 'مستوى النضج الحالي تطويري' in prompt
        assert 'exactly one valid JSON object' in system and 'MARKDOWN TABLE FORMATTING' not in system
        return '```json\n' + _bounded_maturity_reply(intent='progress') + '\n```'

    monkeypatch.setattr(application, '_generate_anthropic', provider)
    with application.app.test_request_context('/'):
        assert _run_structural_repair(application, sections, 'confidence', _contract_context())
    assert len(calls) == 1 and sections['confidence'].startswith(source + '\n\nمستوى النضج المستهدف')


@pytest.mark.parametrize('envelope,changes,required', [
    ('json', {}, 'كهدف مرحلي، مستوى النضج المستهدف هو المستوى 3 خلال 18 شهراً'),
    ('fenced', {'target_level': 3.5, 'horizon_months': [12, 24]},
     'كهدف مرحلي، مستوى النضج المستهدف هو المستوى 3.5 خلال 12 إلى 24 شهراً'),
    ('json', {'target_level': 2, 'intent': 'interim_sustain'},
     'كهدف مرحلي، مستوى النضج المستهدف هو المستوى 2 خلال 18 شهراً لاستدامة المستوى الحالي'),
    ('json', {'evidence_ref': 'framework:NCA DCC',
              'verification_condition': 'توثيق نتائج تدقيق ضوابط NCA DCC ومراجعة أدلة النسخ الاحتياطي في سجل المراجعة'},
     'توثيق نتائج تدقيق ضوابط NCA DCC'),
    ('json', {'evidence_ref': 'factor:1',
              'verification_condition': 'مراجعة سجل متابعة أدلة الخدمة وتوثيق عينة التحقق في تقرير المراجعة'},
     'مراجعة سجل متابعة أدلة الخدمة'),
])
def test_bounded_maturity_response_uses_one_cited_target_and_exact_source(
        structural_application, monkeypatch, envelope, changes, required):
    import json
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

    source = (_structural_confidence_fixture(trajectory=False).replace('78%', '62%')
              + '\n\nنستهدف المستوى الرابع خلال ٣٦ شهراً.').replace('\n', '\r\n')
    calls, sections = [], {'confidence': source}
    reply = _bounded_maturity_reply(**changes)
    if envelope == 'fenced':
        reply = '```json\n' + reply + '\n```'

    def provider(prompt, **kwargs):
        metadata = json.loads(prompt.split('\n', 1)[1])
        assert kwargs['structured_maturity'] and kwargs['content_type'] == 'strategy'
        assert metadata['source_current_levels'] == ['2']
        assert metadata['source_milestones'] == [{'level': '4', 'horizons_months': [[36, 36]]}]
        assert 'اختبار استعادة الخدمة' in metadata['evidence_sources']['risk:1'][1]
        assert 'إطار' in prompt and 'verification_condition' in prompt
        calls.append(prompt)
        return reply

    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections['confidence'].startswith(source + '\r\n\r\n')
    addition = sections['confidence'][len(source):]
    assert required in addition and addition.count('مستوى النضج المستهدف') == 1
    assert not _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    doc = CanonicalStrategyDocument()
    assert bind_provider_confidence(sections['confidence'], 'ar', doc) == sections['confidence']
    assert doc.confidence_score == '62%' and len(doc.risk_register) == 6 and len(calls) == 1


@pytest.mark.parametrize('reply,reason', [
    (_bounded_maturity_reply(target_level=True), 'target_level'),
    (_bounded_maturity_reply(target_level=6), 'target_level'),
    (_bounded_maturity_reply(horizon_months=[6, 18]), 'horizon_out_of_range'),
    (_bounded_maturity_reply(intent='third-stage'), 'intent'),
    (_bounded_maturity_reply(target_level=2), 'intent_baseline'),
    (_bounded_maturity_reply(intent='sustain'), 'intent_baseline'),
    (_bounded_maturity_reply(intent='progress'), 'interim_not_declared'),
    (_bounded_maturity_reply(evidence_ref='risk:90'), 'evidence_ref'),
    (_bounded_maturity_reply(evidence_ref='framework:ISO 9001'), 'evidence_ref'),
    (_bounded_maturity_reply(verification_condition='مراجعة سجلات المحاصيل الزراعية وتوثيق حصاد الحقول في التقرير'), 'condition_evidence'),
    (_bounded_maturity_reply(evidence_ref='framework:NCA DCC', verification_condition='توثيق سجلات حصاد الحقول وفق NCA DCC واعتماد تقرير التفتيش الزراعي'), 'condition_evidence'),
    (_bounded_maturity_reply(verification_condition='توثيق اختبار استعادة الخدمة مع إعلان أن مستوى النضج الحالي هو الرابع'), 'condition_content'),
    (_bounded_maturity_reply(verification_condition='توثيق اختبار استعادة الخدمة والوصول للمستوى الخامس قبل اعتماد التقرير'), 'condition_content'),
    (_bounded_maturity_reply(verification_condition='توثيق اختبار استعادة الخدمة ورفع درجة الثقة إلى تسعين بالمئة'), 'condition_content'),
    (_bounded_maturity_reply(verification_condition='توثيق اختبار استعادة الخدمة خلال 9 أشهر ومراجعة نتائج الاختبار'), 'condition_content'),
    (_bounded_maturity_reply(verification_condition='توثيق اختبار استعادة الخدمة في السجل. اكتمل بالفعل تشغيل الخدمة'), 'condition_content'),
    (_bounded_maturity_reply(current_level=5), 'fields'),
    (_bounded_maturity_reply().replace('"target_level": 3', '"target_level": 4, "target_level": 3'), 'duplicate_field'),
    (_bounded_maturity_reply() + ' trailing text', 'json'),
])
def test_bounded_maturity_refuses_unauthorized_target_or_unbound_evidence(
        structural_application, monkeypatch, reply, reason):
    source = _structural_confidence_fixture(trajectory=False) + '\n\nنستهدف المستوى الرابع خلال ٣٦ شهراً.'
    sections = {'confidence': source}
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **kw: calls.append(1) or reply)
    with pytest.raises(structural_application.RepairError) as error:
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert str(error.value).endswith(':' + reason)
    assert not any('\u0600' <= char <= '\u06ff' for char in str(error.value))
    assert sections == {'confidence': source} and len(calls) == 1


@pytest.mark.parametrize('source,reply,reason', [
    ('نستهدف المستوى الرابع خلال ٣٦ شهراً.', _projection_reply(), 'source_current_missing'),
    ('مستوى النضج الحالي الثاني. مستوى النضج الحالي الرابع.', _projection_reply(), 'source_current_multiple'),
    ('مستوى النضج الحالي الثاني.', 'مستوى النضج الحالي الرابع. ' + _projection_reply(), 'current_changed'),
    ('مستوى النضج الحالي الثاني.', 'خلال ثمانية عشر شهراً بشرط اختبار استعادة الخدمة وتوثيق نتائجه.', 'target_missing'),
    ('مستوى النضج الحالي الثاني.', _projection_reply() + ' نستهدف المستوى الخامس خلال ٣٦ شهراً.', 'multiple_targets'),
    ('مستوى النضج الحالي الثاني. نستهدف المستوى الثالث خلال ٢٤ شهراً.', _projection_reply(), 'source_horizon_changed'),
])
def test_maturity_plain_response_diagnostics_distinguish_source_and_reply(source, reply, reason):
    from release_engine_v3.pr146_maturity import ProjectionError, append_projection
    with pytest.raises(ProjectionError) as error:
        append_projection(source, reply, ['nca_ecc'])
    assert str(error.value).endswith(':' + reason)


def _interim_projection(level='الثالث', horizon='١٨ شهراً'):
    return ('كهدف مرحلي ضمن مسار النضج، ' + _projection_reply(level, horizon))


@pytest.mark.parametrize('earlier,later', [
    ('', 'نستهدف بلوغ المستوى الرابع خلال ٣٦ شهراً.'),
    ('نستهدف المستوى الثاني خلال ستة أشهر.', ''),
    ('نستهدف المستوى الثاني خلال ٦ أشهر.', 'النضج المستهدف النهائي هو المستوى الرابع خلال ثلاث سنوات.'),
    ('نستهدف المستوى الثاني خلال ٦ أشهر، ثم ', 'نستهدف المستوى الرابع خلال ٣٦ شهراً.'),
])
def test_interim_projection_between_committed_milestones_binds_and_is_idempotent(
        structural_application, monkeypatch, earlier, later):
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

    source = (_structural_confidence_fixture(trajectory=False).replace('78%', '62%')
              + '\n\n' + earlier + later).replace('\n', '\r\n')
    sections = {'confidence': source}
    reply = _interim_projection()
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kw: calls.append(prompt) or reply)
    assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections['confidence'] == source + '\r\n\r\n' + reply
    assert not _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert len(calls) == 1 and 'هدف مرحلي' in calls[0]
    import json
    manifest = json.loads(calls[0].split('\n', 1)[1])
    expected = []
    if earlier:
        expected.append({'level': '2', 'horizons_months': [[6, 6]]})
    if later:
        expected.append({'level': '4', 'horizons_months': [[36, 36]]})
    assert manifest['source_milestones'] == expected
    doc = CanonicalStrategyDocument()
    assert bind_provider_confidence(sections['confidence'], 'ar', doc) == sections['confidence']
    assert doc.confidence_score == '62%' and len(doc.risk_register) == 6


@pytest.mark.parametrize('extra,reply', [
    ('نستهدف المستوى الرابع خلال ٦ أشهر.', _interim_projection()),
    ('نستهدف المستوى الثالث خلال ٣٦ شهراً.', _interim_projection(level='الرابع')),
    ('نستهدف المستوى الثاني خلال ٣٦ شهراً.', _interim_projection()),
    ('نستهدف المستوى الرابع خلال ٣٦ شهراً.', _projection_reply()),
    ('نستهدف المستوى الرابع خلال ١٨ شهراً.', _interim_projection()),
    ('نستهدف المستوى الرابع خلال ١٢ إلى ٣٦ شهراً.', _interim_projection()),
    ('نستهدف المستوى الثالث خلال ١٢ إلى ٣٦ شهراً.', _interim_projection()),
    ('نستهدف المستوى الأول خلال ستة أشهر.', _interim_projection()),
    ('نستهدف المستوى الثالث خلال ٣ أشهر. نستهدف المستوى الثاني خلال ٦ أشهر.', _interim_projection()),
    ('نستهدف المستوى الرابع.', _interim_projection()),
    ('نستهدف المستوى الرابع خلال ٣٦ شهراً.', 'مستوى النضج الحالي الثالث. ' + _interim_projection()),
])
def test_interim_projection_rejects_a_conflicting_or_unbound_source_change(
        structural_application, monkeypatch, extra, reply):
    before = _structural_confidence_fixture(trajectory=False) + '\n\n' + extra
    sections = {'confidence': before}
    calls = []
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda prompt, **kw: calls.append(prompt) or reply)
    with pytest.raises(structural_application.RepairError, match='maturity_projection_source_conflict'):
        _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections == {'confidence': before} and len(calls) == 1


@pytest.mark.parametrize('target_with_operational_clock', [
    'نستهدف المستوى الثالث بشرط اكتمال اختبار استعادة الخدمة خلال ١٨ شهراً وتسجيل نتائجه مع الإدارة.',
    'نستهدف المستوى الثالث، وتتم مراجعة نتائج الاختبار خلال ١٨ شهراً بشرط توثيق سجل استعادة الخدمة.',
    'خلال ١٨ شهراً يراجع الموظف كشوف الأصول ثم نستهدف المستوى الثالث بشرط مراجعة سجل الاستعادة.',
])
def test_unrelated_deadlines_never_limit_or_complete_a_maturity_prediction(
        structural_application, monkeypatch, target_with_operational_clock):
    from release_engine_v3.pr146_maturity import projection_facts

    source = _structural_confidence_fixture(trajectory=False) + (
        '\n\nمستوى النضج الحالي هو الثاني. تُراجع إثباتات التدريب خلال ٣ أشهر.'
        '\n\n' + target_with_operational_clock)
    assert not projection_facts(source).complete
    sections = {'confidence': source}
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **kw: _projection_reply())
    assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    assert sections['confidence'] == source + '\n\n' + _projection_reply()


@pytest.mark.parametrize('echo_scope', ['original_line', 'source_section', 'changed_echo'])
def test_maturity_append_removes_only_verbatim_source_echo(
        structural_application, monkeypatch, echo_scope):
    old_milestone = 'المستوى المستهدف النهائي هو المستوى الرابع خلال ٣٦ شهراً.'
    source = _structural_confidence_fixture(trajectory=False) + '\n\n' + old_milestone
    reply = _interim_projection()
    echo = source if echo_scope == 'source_section' else old_milestone
    if echo_scope == 'changed_echo':
        echo = echo.replace('الرابع', 'الخامس')
    sections = {'confidence': source}
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **kw: echo + '\n\n' + reply)
    if echo_scope == 'changed_echo':
        with pytest.raises(structural_application.RepairError, match='source_conflict'):
            _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
        assert sections == {'confidence': source}
    else:
        assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
        assert sections['confidence'] == source + '\n\n' + reply


@pytest.mark.parametrize('phrase', [
    'قد تظل الصلاحيات غير محددة المدة نشطة بعد نقل الموظف، ولذلك يراجعها المالك شهرياً.',
    'هوية المهاجم غير محددة حتى تكتمل مراجعة سجلات النفاذ.',
    'يستدعي أثر غير محدد النطاق اختبار الاستعادة قبل استئناف الخدمة.',
])
def test_environment_factual_arabic_survives_without_a_provider_call(
        structural_application, monkeypatch, phrase):
    from release_engine_v3.pr146_environment_placeholders import environment_placeholders
    source = '\r\n'.join([
        '## 3. البيئة التنظيمية والتهديدات', '', phrase, '',
        '| البُعد | المصدر |', '|---|---|', f'| صلاحيات مميزة | {phrase} |',
    ])
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda *args, **kwargs: pytest.fail('No missing field'))
    assert not environment_placeholders(source)
    assert structural_application._pr146_repair_environment_placeholders(
        source, _contract_context()) == source


def test_environment_placeholder_scan_keeps_source_boundaries():
    from release_engine_v3.pr146_environment_placeholders import environment_placeholders
    source = '\r\n'.join([
        '## 3. البيئة التنظيمية والتهديدات', '',
        '**القطاع:** غير محدد', '',
        '| البُعد | المصدر / الإشارة | المالك |', '|---|---|---|',
        '| صلاحيات غير محددة المدة | غير محدد | مالك الخدمة |',
        '| عطل الربط | سجل الخدمة | مسؤول العمليات |',
    ])
    hits = environment_placeholders(source)
    assert len(hits) == 2
    assert [item['kind'] for item in hits] == ['field', 'cell']
    assert [source[item['start']:item['end']].strip() for item in hits] == ['غير محدد'] * 2
    assert hits[0]['id'] != hits[1]['id']
    assert hits[0]['start'] < hits[1]['start']
    assert 'القطاع' in hits[0]['label'] and 'المصدر' in hits[1]['label']


def _gap_marker_source(field, replacement):
    from release_engine_v3.pr146_gap_placeholders import _source_units
    source = _structural_sections()['gaps'].replace('\n', '\r\n')
    unit, start, location = next((unit, offset, loc) for unit, offset, loc in _source_units(source)
                                 if loc.get('gap_id') == '1' and loc['field'] == field
                                 and loc.get('step') in ('', '1'))
    leading = len(unit) - len(unit.lstrip())
    start += leading
    return source[:start] + replacement + source[start + len(unit.strip()):]


@pytest.mark.parametrize('field,phrase', [
    ('description', 'موقع إقامة بيانات الخدمة غير محدد في عقد المزود الذي راجعه فريق التقييم.'),
    ('description', 'مسؤول اعتماد الصلاحيات غير محدد في محضر اللجنة، ولم يقدم فريق التدقيق قرار تفويض موثقاً.'),
    ('description', 'قد تبقى الصلاحيات غير محددة المدة سارية بعد انتقال المستخدم إلى قسم جديد.'),
    ('status', 'مسار استثناء التشفير غير محدد ضمن سجل الاستثناءات الذي راجعه المعنيون.'),
    ('action', 'مطابقة سجل الخدمة التي موقع تخزينها غير محدد في عقد المزود مع سجل الأصول المراجع.'),
    ('description', 'The location is not specified in the reviewed contract or in the asset register.'),
])
def test_documented_gap_observation_has_no_provider_call_and_keeps_bytes(
        structural_application, monkeypatch, field, phrase):
    source = _gap_marker_source(field, phrase)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: pytest.fail('model call'))
    from release_engine_v3.pr146_environment_placeholders import _UNSPECIFIED
    assert _UNSPECIFIED.search(phrase)
    assert structural_application._pr146_repair_gap_placeholders(source) == source


@pytest.mark.parametrize('field,marker', [
    ('owner', 'غير محدد'), ('timeframe', 'غير محدد بعد'), ('output', 'Not specified'),
    ('priority', 'غير محددة حالياً'), ('status', '[غير محدد]'), ('gap', 'TBD'),
    ('row_num', 'غير محدد'), ('step', 'غير محدد'), ('description', 'المالك: [غير محدد]'),
    ('description', 'الرقم المستهدف غير محدد في سجل القياس الذي راجعه فريق التدقيق.'),
    ('description', 'مستوى النضج الحالي غير محدد في عقد الخدمة الذي راجعه فريق التدقيق.'),
    ('description', 'المالك غير محدد. تطلب مراجعة نتيجة الاختبار في سجل التدقيق لدى المزود.'),
    ('description', 'الرقم المستهدف غير محدد'), ('description', 'مستوى النضج: غير محدد'),
    ('description', 'الدليل: غير محدد، لعدم توفر سجل القبول'),
])
def test_gap_required_values_fail_with_only_structural_diagnostic(
        structural_application, monkeypatch, capsys, field, marker):
    source = _gap_marker_source(field, marker)
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: pytest.fail('model call'))
    with pytest.raises(structural_application.RepairError, match='gap_placeholder_required_value_missing'):
        structural_application._pr146_repair_gap_placeholders(source)
    log = capsys.readouterr().out
    assert 'GAP-SOURCE-MARKER' in log and 'field=' + field in log and 'kind=' in log
    assert marker not in log and 'إقامة البيانات' not in log



def test_gap_status_notes_repair_only_bound_descriptions(structural_application, monkeypatch):
    import json
    from release_engine_v3.pr146_gap_placeholders import gap_markers

    status5 = 'الحالة الحالية غير محددة'
    status7 = 'الوضع الحالي غير محدد'
    source = (
        '## 4. تحليل الفجوات\r\n\r\n'
        '| # | الفجوة | الوصف | الأولوية | الحالة |\r\n'
        '|---|---|---|---|---|\r\n'
        f'| 5 | تصنيف البيانات | تتطلب سجلات التصنيف مراجعة دورية؛ {status5}. | عالية | مفتوحة |\r\n'
        f'| 7 | إدارة مفاتيح التشفير | تعتمد المتابعة على سجلات العمليات. {status7}؟ | متوسطة | مفتوحة |\r\n'
    )
    actions = {'5': 'مراجعة سجل تصنيف البيانات وتوثيق نتيجة التحقق',
               '7': 'فحص سجل مفاتيح التشفير وتوثيق نتيجة التحقق'}
    calls = []

    def provider(prompt, **kwargs):
        fields = json.loads(prompt.split('GAP_PLACEHOLDERS_JSON:\n', 1)[1])['fields']
        assert [field['row_number'] for field in fields] == ['5', '7']
        calls.append(fields)
        return json.dumps({'repairs': [
            {'id': field['id'], 'verification_action': actions[field['row_number']]}
            for field in fields]}, ensure_ascii=False)

    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    candidate = structural_application._pr146_repair_gap_placeholders(source)
    prefix = 'لم تتوفر معلومة موثقة في بيانات التقييم؛ خطوة التحقق المقترحة: '
    assert candidate == source.replace(status5, prefix + actions['5']).replace(
        status7, prefix + actions['7'])
    assert len(calls) == 1
    assert not gap_markers(candidate)


@pytest.mark.parametrize('description,slot_text', [
    ('التقييم رصد تأخر المراجعة؛ (حالة التحقق: غير محددة).', 'حالة التحقق: غير محددة'),
    ('( حالة التحقق: غير محددة )؛ راجع المالك سجل الأدلة.', 'حالة التحقق: غير محددة'),
    ('الحالة الحالية غير محددة. راجع المالك سجل التقييم.', 'الحالة الحالية غير محددة'),
    ('راجع المالك السجل؛ **التفاصيل: غير محددة**؛ وفحص نتائج التدقيق.', 'التفاصيل: غير محددة'),
    ('راجع المالك السجل. [الوضع الحالي：غير محدد]؟', 'الوضع الحالي：غير محدد'),
    ('أفاد فريق التقييم بأن حالة التحقق غير محددة؛ تابع الفحص.', None),
    ('حالة التحقق غير محددة بعد على مستوى الإدارة.', None),
    ('حالة التحقق غير محددة؛ لأن نطاق القياس لم يُعتمد.', None),
    ('(حالة التحقق: غير محددة]؛ سجل التقرير.', None),
    ('حالة التحقق غير محددة، والمالك لم يحدد تاريخ الاعتماد.', None),
    ('نطاق التشفير غير محدد؛ وثقت نتيجة النسخ في السجل الذي راجعه الفاحص.', None),
])
def test_gap_status_clause_requires_exact_boundaries_and_preserves_adjacent_text(description, slot_text):
    from release_engine_v3.pr146_gap_placeholders import apply_gap_actions, gap_markers
    source = _gap_marker_source('description', description)
    slot, = gap_markers(source)
    assert slot['editable'] == (slot_text is not None)
    if slot['editable']:
        import json
        action = 'مراجعة سجل تصنيف البيانات وتوثيق نتيجة التحقق'
        assert source[slot['start']:slot['end']] == slot_text
        reply = json.dumps({'repairs': [{'id': slot['id'], 'verification_action': action}]})
        result = apply_gap_actions(source, [slot], reply)
        assert result == source.replace(slot_text,
            'لم تتوفر معلومة موثقة في بيانات التقييم؛ خطوة التحقق المقترحة: ' + action, 1)
        assert not gap_markers(result)


@pytest.mark.parametrize('field,field_prefix', [
    ('description', 'لم تتوفر معلومة موثقة في بيانات التقييم؛ خطوة التحقق المقترحة: '),
    ('action', 'إجراء تحقق مقترح: '),
])
def test_gap_repair_changes_only_bound_slot_and_keeps_other_source_cells(
        structural_application, monkeypatch, field, field_prefix):
    import json
    source = _gap_marker_source(field, 'غير محدد')
    calls = []
    action = 'مراجعة سجل تصنيف البيانات وتوثيق نتيجة التحقق'
    def provider(prompt, **kwargs):
        manifest = json.loads(prompt.split('GAP_PLACEHOLDERS_JSON:\n')[1])
        assert len(manifest['fields']) == 1 and 'تصنيف' in manifest['fields'][0]['row_label']
        assert manifest['fields'][0]['row_number'] == '1'
        calls.append(1)
        return json.dumps({'repairs': [{'id': manifest['fields'][0]['id'], 'verification_action': action}]},
                          ensure_ascii=False)
    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    result = structural_application._pr146_repair_gap_placeholders(source)
    assert result == source.replace('غير محدد', field_prefix + action)
    assert structural_application._pr146_repair_gap_placeholders(result) == result
    assert len(calls) == 1


@pytest.mark.parametrize('action', [
    'مراجعة سجل التفويض وتوثيق نتيجة التحقق',  # no relation to this gap
    'تم تحديد مالك تصنيف البيانات وتوثيق قرار تعيين المسؤول',
    'مراجعة سجل تصنيف البيانات خلال ١٨ شهراً',
])
def test_gap_placeholder_refuses_generic_or_asserted_actions(structural_application, monkeypatch, action):
    import json
    source = _gap_marker_source('description', 'غير محدد')
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k:
                        json.dumps({'repairs': [{'id': 1, 'verification_action': action}]}, ensure_ascii=False))
    with pytest.raises(structural_application.RepairError, match='gap_placeholder_action'):
        structural_application._pr146_repair_gap_placeholders(source)


@pytest.mark.parametrize('case', ['observation', 'missing_owner'])
def test_actual_generation_gate_distinguishes_gap_finding_from_missing_owner_before_guides(
        structural_application, monkeypatch, case):
    import re
    from flask import session
    app = structural_application
    sections = _structural_sections()
    sections['environment'] += '\n\n' + _environment_additions()
    value = 'موقع إقامة البيانات غير محدد في عقد المزود الذي خضع للمراجعة ضمن التقييم.'
    sections['gaps'] = (_gap_marker_source('description', value) if case == 'observation'
                        else _gap_marker_source('owner', 'غير محدد'))
    sections['kpis'] = sections['kpis'].split('### أدلة تقييم مؤشرات الأداء')[0]
    order = ('vision', 'pillars', 'environment', 'gaps', 'roadmap', 'kpis', 'confidence')
    seed = '\n\n[SECTION]\n\n'.join(
        re.sub(r'^##\s*', f'## {num}. ', sections[key], count=1)
        for num, key in enumerate(order, 1))
    def structural_boundary(*args, **kwargs):
        assert case == 'observation' and value in args[0]['gaps']
        raise _PromptBoundaryReached()
    monkeypatch.setattr(app, '_pr146_repair_structural_provider_section', structural_boundary)
    monkeypatch.setattr(app, 'generate_ai_content', lambda *a, **k: seed)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **k: None)
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **k: 'offline-capture')
    with app.app.test_request_context('/api/generate-strategy', method='POST', json=_contract_context()):
        session['user_id'] = 146
        if case == 'observation':
            with pytest.raises(_PromptBoundaryReached):
                app.api_generate_strategy()
        else:
            response, status = app.api_generate_strategy()
            assert status == 422 and response.get_json()['strategy_id'] is None
            assert response.get_json()['placeholder_sections'] == ['gaps']
            assert 'تحليل الفجوات' in response.get_json()['error']


def _environment_placeholder_fixture():
    return ('## 3. البيئة التنظيمية والتهديدات\r\n\r\n**القطاع:** غير محدد\r\n\r\n'
            'قد يستمر تفويض غير محدد المدة؛ يحتفظ مالك الخدمة بسجل المراجعات.\r\n\r\n'
            '| البُعد | المصدر / الإشارة | المالك |\r\n|---|---|---|\r\n'
            '| امتيازات الحسابات | غير محدد | فريق الحماية |\r\n'
            '| انقطاع الخدمة | سجل الاختبار ٣١ | مسؤول التشغيل |\r\n')


def test_environment_repairs_bind_to_the_supplied_facts_and_only_change_missing_values(
        structural_application, monkeypatch):
    import json
    from release_engine_v3.pr146_environment_placeholders import environment_placeholders
    source = _environment_placeholder_fixture()
    context = dict(_contract_context(), sector='الخدمات العامة')
    action = 'مراجعة سجل التفويض وتوثيق نتيجة التحقق مع مالك العملية'
    calls = []

    def provider(prompt, *args, **kwargs):
        payload = json.loads(prompt.split('ENVIRONMENT_PLACEHOLDERS_JSON:\n')[-1])
        calls.append(payload)
        assert len(payload['fields']) == 1
        field = payload['fields'][0]
        assert 'المصدر' in field['label']
        repairs = [{'id': field['id'], 'verification_action': action}]
        return json.dumps({'repairs': repairs}, ensure_ascii=False)

    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    repaired = structural_application._pr146_repair_environment_placeholders(source, context)
    assert len(calls) == 1
    assert not environment_placeholders(repaired)
    assert '**القطاع:** الخدمات العامة' in repaired
    row = next(line for line in repaired.splitlines() if line.startswith('| امتيازات الحسابات'))
    replacement = row.split('|')[2].strip()
    assert action in replacement
    assert 'لم تتوفر معلومة موثقة في بيانات التقييم' in replacement
    # Every other character is owned by the source, including CRLF, the valid
    # negative narrative, row identity, the owner and the complete second row.
    assert repaired == source.replace('**القطاع:** غير محدد', '**القطاع:** الخدمات العامة').replace(
        '| امتيازات الحسابات | غير محدد |', f'| امتيازات الحسابات | {replacement} |')


@pytest.mark.parametrize('invalid', ['new_value', 'wrong_field', 'wrong_id', 'duplicate', 'empty'])
def test_environment_repair_rejects_unbound_or_invented_facts(
        structural_application, monkeypatch, invalid):
    import json
    source = _environment_placeholder_fixture()
    context = dict(_contract_context(), sector='الخدمات العامة')

    def provider(prompt, *args, **kwargs):
        fields = json.loads(prompt.split('ENVIRONMENT_PLACEHOLDERS_JSON:\n')[-1])['fields']
        field = next(f for f in fields if 'المصدر' in f['label'])
        repair = {'id': field['id'], 'verification_action': 'مراجعة المصدر مع المالك للتحقق من سجل الخدمة.'}
        if invalid == 'new_value':
            repair = {'id': field['id'], 'value': 'اعتمد المجلس الربط يوم الأحد.'}
        elif invalid == 'wrong_field':
            repair = {'id': field['id'], 'source_key': 'sector'}
        elif invalid == 'wrong_id':
            repair['id'] = 'unknown-slot'
        others = [{'id': f['id'], 'source_key': 'sector'} for f in fields if f['id'] != field['id']]
        repairs = [] if invalid == 'empty' else others + [repair] * (2 if invalid == 'duplicate' else 1)
        return json.dumps({'repairs': repairs}, ensure_ascii=False)

    monkeypatch.setattr(structural_application, 'generate_ai_content', provider)
    with pytest.raises(structural_application.RepairError):
        structural_application._pr146_repair_environment_placeholders(source, context)


def test_required_environment_facts_use_only_original_request_without_regeneration(
        structural_application, monkeypatch):
    source = '**القطاع:** غير محدد\n\nتُراجع أدلة استمرارية الخدمات كل ثلاثة أشهر.'
    app = structural_application
    monkeypatch.setattr(app, 'generate_ai_content',
                        lambda *args, **kwargs: pytest.fail('Must not infer a missing sector'))
    context = dict(_contract_context(), sector='الخدمات العامة')
    assert app._pr146_repair_environment_placeholders(source, context) == source.replace(
        'غير محدد', 'الخدمات العامة')
    with pytest.raises(app.RepairError):
        app._pr146_repair_environment_placeholders(source, dict(context, sector=''))


@pytest.mark.parametrize('table', [
    'الحقل | القيمة\r\n---|---\r\nالقطاع | غير محدد',
    'الحقل | القيمة | ملاحظة\r\n---|---|---\r\nالقطاع | غير محدد | مدخل من نموذج التقييم',
])
def test_optional_outer_table_pipes_keep_exact_environment_fact_bindings(
        structural_application, monkeypatch, table):
    from release_engine_v3.pr146_environment_placeholders import environment_placeholders
    hits = environment_placeholders(table)
    assert len(hits) == 1
    slot = hits[0]
    assert table[slot['start']:slot['end']] == 'غير محدد'
    app = structural_application
    monkeypatch.setattr(app, 'generate_ai_content',
                        lambda *args, **kwargs: pytest.fail('Sector supplied in original request'))
    assert app._pr146_repair_environment_placeholders(table, {'sector': 'حكومي'}) == table.replace(
        'غير محدد', 'حكومي')


def test_environment_unverified_cell_keeps_its_provided_limitation(
        structural_application, monkeypatch):
    import json
    app = structural_application
    source = ('البُعد | المصدر / الإشارة | الإجراء\n---|---|---\n'
              'حوكمة الصلاحيات | غير محدد، لأن التقييم لم يوثق مصدره | متابعة العينة')
    action = 'مراجعة سجل التفويض وتوثيق نتيجة التحقق مع مالك العملية'
    def provider(prompt, *args, **kwargs):
        fields = json.loads(prompt.split('ENVIRONMENT_PLACEHOLDERS_JSON:\n')[-1])['fields']
        assert len(fields) == 1
        return json.dumps({'repairs': [{'id': fields[0]['id'], 'verification_action': action}]},
                          ensure_ascii=False)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    actual = app._pr146_repair_environment_placeholders(source, _contract_context())
    assert actual.startswith(source.split('غير محدد', 1)[0])
    assert actual.endswith('، لأن التقييم لم يوثق مصدره | متابعة العينة')
    assert action in actual and 'لم تتوفر معلومة موثقة في بيانات التقييم' in actual


def test_malformed_environment_table_cannot_bind_a_value_to_the_wrong_column(
        structural_application, monkeypatch):
    app = structural_application
    source = 'الحقل | القيمة | الملاحظات\n---|---|---\nالقطاع | غير محدد'
    monkeypatch.setattr(app, 'generate_ai_content',
                        lambda *args, **kwargs: pytest.fail('No valid table cell identity'))
    with pytest.raises(app.RepairError):
        app._pr146_repair_environment_placeholders(source, {'sector': 'حكومي'})


def _qualify_vision_outcomes(text):
    lines = []
    for line in text.splitlines():
        cells = line.split('|')
        if len(cells) == 7 and cells[1].strip().isdigit():
            suffix = ' بأدلة SOC وIAM' if cells[1].strip() == '2' else ''
            cells[2] = cells[2].rstrip() + suffix + ' وفق ضوابط NCA ECC وNCA DCC '
            line = '|'.join(cells)
        lines.append(line)
    return '\n'.join(lines)


def test_qualified_vision_preserves_the_eight_provider_rows(contract_application, monkeypatch):
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    sections = _contract_sections()
    original = _qualify_vision_outcomes(sections['vision'])
    sections['vision'] = original
    assert provider_section_contract_defects('vision', original) == []
    assert contract_application.count_valid_objective_rows(original) == 8
    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section',
                        lambda **kwargs: pytest.fail('Complete source must not be regenerated'))
    summary = _run_contract_synth(contract_application, 'vision', sections, _contract_context())
    assert summary['preserved'] == 8 and summary['rebuilt'] is False
    assert sections['vision'] == original


@pytest.mark.parametrize('replacement,expected', [
    ('رفع امتثال الضوابط بأدلة SOC وIAM', 'so_duplicate_family:framework_compliance'),
    ('تفعيل SOC وIAM', 'so_required_family_missing:soc_siem'),
    ('تعزيز النتائج التشغيلية', 'so_required_family_missing:soc_siem'),
])
def test_qualified_vision_requires_a_distinct_outcome_in_each_name(replacement, expected):
    from release_engine_v3.pr146_provider_contract import (
        provider_section_contract_defects, section_meets_provider_contract,
    )

    original = _qualify_vision_outcomes(_contract_sections()['vision'])
    changed = original.replace('تحسين كشف SOC SIEM غيم-73', replacement)
    assert changed != original
    assert expected in provider_section_contract_defects('vision', changed)
    assert not section_meets_provider_contract('vision', changed)


@pytest.mark.parametrize('heading', [
    '## الركيزة 3: الهوية وحماية البيانات',
    '### الركيزة الثالثة: الهوية وحماية البيانات',
    '#### الهوية وحماية البيانات',
])
def test_third_pillar_owned_heading_accepts_unambiguous_markdown_wrappers(heading):
    from release_engine_v3.pr146_pillar_repair import normalize_third_pillar_reply, third_pillar_heading

    reply = normalize_third_pillar_reply(f'```markdown\n{heading}\n```')
    assert third_pillar_heading(reply)
    wrong = '### الركيزة 4: الهوية وحماية البيانات'
    assert not third_pillar_heading(normalize_third_pillar_reply(wrong))


def test_dcc_objective_requires_independent_outcome_not_framework_name():
    from release_engine_v3.document_quality_spec import _objective_family

    assert _objective_family('حماية البيانات الحساسة وفق NCA DCC') == 'data_protection_dcc'
    assert _objective_family('رفع امتثال NCA DCC لأصول الجهة') == 'compliance_ecc_dcc'


@pytest.mark.parametrize('title,accepted', [
    ('رفع تغطية تصنيف البيانات الحساسة (ضوابط NCA DCC)', True),
    ('إثبات الامتثال لضوابط DCC من خلال تصنيف البيانات', False),
    ('رفع مستوى الامتثال لضوابط حماية البيانات وفق DCC', False),
])
def test_dcc_json_delta_binds_one_operational_row(title, accepted):
    from release_engine_v3.pr146_coverage_delta import merge_coverage_delta, plan_coverage_delta
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    source = _contract_sections()['vision']
    lines = source.splitlines()
    last = next(i for i, line in enumerate(lines) if line.startswith('| 8 |'))
    lines[last] = ('| 8 | رفع امتثال NCA CCC لعقود غيم-73 | '
                   '90% من عقود الخدمات تتضمن شروط التحقق من الامتثال | '
                   'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73 | 18 شهراً |')
    source = '\n'.join(lines)
    plan = plan_coverage_delta(source, 'strategic_objectives', objective_family='data_protection_dcc')
    assert plan is not None
    row = {'row_num': '9', 'objective': title,
           'target': '95% من مجموعات البيانات الحساسة مصنفة في جرد الجهة',
           'rationale': 'إثبات اعتماد تصنيف المجموعات الحرجة', 'timeframe': '6 أشهر'}
    reply = json.dumps(row, ensure_ascii=False)
    if accepted:
        candidate = merge_coverage_delta(plan, reply)
        assert not provider_section_contract_defects('vision', candidate)
        assert lines[2] in candidate
        assert 'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73' in candidate
        with pytest.raises(ValueError, match='coverage_delta_wrong_row'):
            merge_coverage_delta(plan, reply.replace('"9"', '"2"', 1))
        with pytest.raises(ValueError, match='coverage_delta_json_invalid'):
            merge_coverage_delta(plan, reply[:-1] + ', "row_num": "9"}')
    else:
        with pytest.raises(ValueError, match='coverage_delta_not_data_protection'):
            merge_coverage_delta(plan, reply)


def test_pr146_clears_only_proven_final_rebuild_failures(contract_application):
    app = contract_application
    cfg = ('ar', 'Cyber Security', 'NCA ECC, NCA DCC, NCA CCC', _contract_context())
    sections = _contract_sections()
    status = {'pillars': 'failed', 'vision': 'failed',
              'synth_status': {'pillars': 'failed', 'vision': 'failed', 'gaps': 'failed'}}
    evidence = {'pillars': {'rebuilt': True}, 'objectives': {'rebuilt': True},
                'synth_status': {'vision': 'failed'}}
    broken = {**sections, 'pillars': '## محاور بلا مبادرات'}
    assert app._pr146_clear_rebuilt_synthesis_failures(status, evidence, broken, *cfg) == ()
    assert app._pr146_clear_rebuilt_synthesis_failures(
        status, {**evidence, 'pillars': {'rebuilt': False}}, sections, *cfg) == ()
    assert app._pr146_clear_rebuilt_synthesis_failures(status, evidence, sections, *cfg) == ('pillars',)
    assert status == {'vision': 'failed', 'synth_status': {'vision': 'failed', 'gaps': 'failed'}}


@pytest.mark.parametrize('zero_base', ['١٢٣٤٥٦٧٨', '۱۲۳۴۵۶۷۸'])
def test_scope_repair_preserves_localized_objective_ids_and_other_rows(
        contract_application, monkeypatch, zero_base):
    import json
    import re
    sections = _contract_sections()
    source = sections['vision'].replace('| # |', '| الرقم |', 1)
    source = source.replace('متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '95%')
    source = re.sub(r'(?m)^\| ([1-8]) \|',
                    lambda match: '| ' + zero_base[int(match[1]) - 1] + ' |', source)
    sections['vision'] = source
    app = contract_application
    assert app.count_valid_objective_rows(source) == 0
    captured = []
    def reply(**kwargs):
        plan = kwargs['objective_scope']
        captured.append(plan.scope_ids)
        return json.dumps({'scopes': [{'id': '3',
                          'scope': 'من إجمالي سجلات اختبار كشف الحوادث الحرجة',
                          'proposed_measure': None}], 'awareness': None}, ensure_ascii=False)
    monkeypatch.setattr(app, 'ai_repair_strategy_section', reply)
    result = _run_contract_synth(app, 'vision', sections, _contract_context())
    assert result['rebuilt'] and result['total_after'] == 8
    assert captured == [('3',)]
    repaired = sections['vision']
    assert f'| {zero_base[2]} |' in repaired
    for line in source.splitlines():
        if line.startswith('| ') and not line.startswith(f'| {zero_base[2]} |'):
            assert line in repaired


def test_vision_rejection_retains_source_and_next_prompt_gets_precise_codes(
        contract_application, monkeypatch):
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    sections = _contract_sections()
    complete = sections['vision']
    original = _main_table_count(complete, 7)
    sections['vision'] = original
    rejected = complete.replace('متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '95%')
    assert 'so_target_percent_only' in provider_section_contract_defects('vision', rejected)
    context = _contract_context()
    captured = []

    def repair(**kwargs):
        captured.append(kwargs['validation_error'])
        return rejected

    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', repair)
    for _ in range(2):
        with pytest.raises(contract_application.RepairError, match='so_target_percent_only'):
            _run_contract_synth(contract_application, 'vision', sections, context)
        assert sections['vision'] == original
    assert 'so_required_family_missing:data_protection_dcc' in captured[0]
    assert 'so_target_percent_only' in captured[1]


@pytest.mark.parametrize('change', ['metric', 'identity', 'rationale', 'timeframe'])
def test_vision_repair_keeps_bound_source_facts_and_identifiers(
        contract_application, monkeypatch, change):
    sections = _contract_sections()
    complete = sections['vision']
    original = _main_table_count(complete, 7)
    sections['vision'] = original
    substitutions = {
        'metric': ('≤ 12 دقيقة', '≤ 42 دقيقة'),
        'identity': ('| 3 |', '| 23 |'),
        'rationale': ('خفض زمن بقاء الحوادث', 'تعقب زمن بقاء الحوادث'),
        'timeframe': ('| 6 أشهر |', '| 7 أشهر |'),
    }
    before, after = substitutions[change]
    candidate = complete.replace(before, after)
    assert candidate != complete
    context = _contract_context()
    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', lambda **kwargs: candidate)
    with pytest.raises(contract_application.RepairError, match='so_source_row_changed'):
        _run_contract_synth(contract_application, 'vision', sections, context)
    assert sections['vision'] == original
    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', lambda **kwargs: complete)
    assert _run_contract_synth(contract_application, 'vision', sections, context)['rebuilt']
    assert sections['vision'] == complete


def test_vision_provider_claims_preserve_existing_rows_in_targeted_repair(
        contract_application, monkeypatch):
    sections = _contract_sections()
    original = _qualify_vision_outcomes(sections['vision'])
    sections['vision'] = original
    changed = original.replace('≤ 12 دقيقة', '≤ 40 دقيقة')
    assert changed != original
    monkeypatch.setattr(contract_application, 'generate_ai_content', lambda *a, **kw: changed)
    contract_application._targeted_section_repair(
        sections, ['strategic_objectives_row_schema_violation'], 'technical', 'ar',
        'Cyber Security', 'NCA ECC, NCA DCC, NCA CCC', 'جهة الاختبار', 'allocated',
        'developing', generation_mode='consulting', request_context=_contract_context())
    assert sections['vision'] == original


def _partial_environment_with_source_matrix():
    regulatory = ('تحدد اللوائح التنظيمية NCA ECC وNCA DCC وNCA CCC مسؤوليات الجهة وملاك '
                  'خدماتها في حماية المعلومات وتوثيق التفويض وقياس الامتثال وفق سجل الموقع.')
    threat, business, matrix = _environment_additions().split('\n\n')
    original = '## 3. البيئة التنظيمية والتهديدات\n\n' + '\n\n'.join((regulatory, threat, matrix))
    return original, business


@pytest.mark.parametrize('reply_shape', ['bare', 'canonical-heading', 'heading-and-source-echo'])
def test_partial_environment_retries_only_missing_parts_and_keeps_every_original_cell(
        structural_application, monkeypatch, reply_shape):
    import json
    from types import SimpleNamespace
    from release_engine_v3.pr146_environment_evidence import bind_provider_environment

    app = structural_application
    original, business = _partial_environment_with_source_matrix()
    assert app._count_substantive_paragraphs(original) == 2
    assert app.validate_environment_richness({'environment': original}, 'ar') == [
        ('environment_paragraphs_insufficient', '2/3 substantive paragraphs')]
    calls = []

    def provider(prompt, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            return 'ملخص الحالة.'
        manifest = json.loads(prompt.split('ENVIRONMENT_MISSING_PARTS_JSON:\n')[-1])
        assert manifest == {'missing_paragraphs': 1, 'missing_topics': [],
                            'missing_structure': False, 'missing_frameworks': []}
        assert original in prompt
        return {'bare': business,
                'canonical-heading': original.splitlines()[0] + '\n\n' + business,
                'heading-and-source-echo': original + '\n\n' + business}[reply_shape]

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    accepted = app._pr146_recover_provider_environment(original, 'ملف الجهة', _CONTRACT_FRAMEWORKS)
    assert len(calls) == 2
    assert accepted == original + '\n\n' + business
    assert bind_provider_environment(accepted, 'ar', SimpleNamespace()) == accepted


@pytest.mark.parametrize('kind', ['changed-matrix', 'replaced-prose', 'truncated', 'quota'])
def test_environment_retry_never_accepts_full_rewrites_or_spends_a_third_call(
        structural_application, monkeypatch, kind):
    app = structural_application
    original, business = _partial_environment_with_source_matrix()
    changed_matrix = original[original.index('| # |'):].replace('سجل الخدمة 2', 'معلومة مغايرة')
    calls = []

    def provider(prompt, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            return 'سطر وجيز.'
        if kind == 'quota':
            raise app.TokenQuotaExceededError(100, 100)
        return {'changed-matrix': business + '\n\n' + changed_matrix,
                'replaced-prose': (original.split('\n\n')[1].replace('سجل الموقع', 'سجل آخر')
                                   + '\n\n' + business),
                'truncated': 'موجز قصير للغاية.'}[kind]

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    with pytest.raises(app.TokenQuotaExceededError if kind == 'quota' else app.RepairError):
        app._pr146_recover_provider_environment(original, 'ملف الجهة', _CONTRACT_FRAMEWORKS)
    assert len(calls) == 2


@pytest.mark.parametrize('topic', ['المالك', 'تاريخ الانتهاء', 'مستوى النضج', 'خط الأساس', 'الدليل المطلوب'])
def test_gap_metadata_rows_cannot_substitute_an_action_for_required_value(
        structural_application, monkeypatch, topic):
    source = ('# | الفجوة | الوصف | الأولوية | الحالة\n---|---|---|---|---\n'
              f'1 | {topic} | غير محدد | عالية | مفتوحة')
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: pytest.fail('model call'))
    with pytest.raises(structural_application.RepairError, match='gap_placeholder_required_value_missing'):
        structural_application._pr146_repair_gap_placeholders(source)


@pytest.mark.parametrize('variant', ['same_id', 'different_title', 'wrong_width', 'also_missing_owner'])
def test_gap_repair_requires_unique_source_and_every_flagged_field_to_be_resolvable(
        structural_application, monkeypatch, variant):
    from release_engine_v3.pr146_gap_placeholders import _source_units
    source = _gap_marker_source('action', 'غير محدد')
    _, _, target = next((unit, offset, loc) for unit, offset, loc in _source_units(source)
                        if loc.get('field') == 'action' and unit.strip() == 'غير محدد')
    if variant == 'different_title':
        guide = next(line for line in source.splitlines() if line.startswith('#') and target['row_label'] in line)
        source = source.replace(guide, guide.replace(target['row_label'], 'موضوع مختلف'))
    elif variant == 'same_id':
        row = next(line for line in source.splitlines() if line.startswith('| 1 | ' + target['row_label']))
        source = source.replace(row, row + '\r\n' + row)
    elif variant == 'wrong_width':
        source = source.replace('| غير محدد |', '| خلية زائدة | غير محدد |')
    else:
        unit, offset, _ = next((unit, offset, loc) for unit, offset, loc in _source_units(source)
                               if loc.get('field') == 'owner' and loc.get('gap_id') == '1')
        source = source[:offset] + unit.replace(unit.strip(), 'غير محدد') + source[offset + len(unit):]
    monkeypatch.setattr(structural_application, 'generate_ai_content', lambda *a, **k: pytest.fail('model call'))
    with pytest.raises(structural_application.RepairError, match='gap_placeholder_required_value_missing'):
        structural_application._pr146_repair_gap_placeholders(source)


@pytest.mark.parametrize('scenario', ['absent', 'unspecified_structure', 'multiple_sources', 'legacy', 'foreign', 'none_and_tcc'])
def test_normal_primary_and_missing_gap_receive_grounded_sources(
        structural_application, monkeypatch, scenario):
    import json
    import sqlite3
    from flask import session

    app = structural_application
    controls = ['تشفير المخازن', 'نسخ قواعد البيانات']
    extra = 'تشغّل الجهة دليلاً لمستويات الخدمة وتراجع تغييرات الصلاحيات.'
    challenge = 'تأخر اعتماد الاستثناءات السحابية.' + ' مراجعة موثقة.' * 155 + ' المطلوب حصر الاستثناءات النشطة.'
    context = _contract_context(technologies=controls, additional_tech=extra,
                                challenges=challenge, org_structure='hybrid')
    if scenario == 'unspecified_structure':
        context.pop('org_structure')
    if scenario == 'none_and_tcc':
        context.update(org_structure='none', frameworks=_CONTRACT_FRAMEWORKS + ['nca_tcc'],
                       requested_frameworks=_CONTRACT_FRAMEWORKS + ['nca_tcc'])
    owned = scenario in ('multiple_sources', 'legacy')
    advisory_summary = 'أظهر تقييم العينة أن ملف الاستثناءات يحتاج إلى مراجعة ثانية.'
    finding = {'name': 'اختلاف في مصدر سجلات الاستثناء', 'description': 'لم تتطابق عينتان من السجلين.'}
    prepass_finding = {'name': 'تأخر تحديث مسار الموافقات', 'description': 'أظهر القياس تأخراً في مسار الاعتماد.'}
    db = sqlite3.connect(':memory:')
    db.row_factory = sqlite3.Row
    db.execute('CREATE TABLE diagnostic_sessions(id INTEGER, user_id INTEGER, domain TEXT, '
               'diagnostic_data TEXT, summary TEXT, key_assumptions TEXT, key_unknowns TEXT, missing_evidence TEXT)')
    if owned or scenario == 'foreign':
        context.update(diagnostic_id=41)
        db.execute('INSERT INTO diagnostic_sessions VALUES(?,?,?,?,?,?,?,?)', (
            41, 146 if owned else 983, 'Cyber Security', '{"0":"partial"}', advisory_summary,
            '["فرضية نطاق العينة"]', '["لم يوثق توقيت الاختبار"]', '["محضر إقرار القياس"]'))
    if scenario == 'legacy':
        db.execute('ALTER TABLE diagnostic_sessions ADD COLUMN key_gaps TEXT')
        db.execute('UPDATE diagnostic_sessions SET key_gaps=?', ('["تباين مسارات التدقيق"]',))
    if scenario == 'multiple_sources':
        context.update(diagnostic_gaps=[finding], _diagnostic_gaps=['غياب الربط بين سجلي العينة'])
        monkeypatch.setattr(app, 'diagnose_org_gaps', lambda *a, **kw: [prepass_finding])
    monkeypatch.setattr(app, 'get_db', lambda: db)
    monkeypatch.setattr(app, 'check_generation_rate_limit', lambda *a: (True, 0))
    monkeypatch.setattr(app, 'check_usage_limit', lambda *a: (True, 0, 100))
    monkeypatch.setattr(app, '_get_org_memory_context', lambda *a: '')
    monkeypatch.setattr(app, 'get_sector_intelligence', lambda *a: '')
    monkeypatch.setattr(app, 'get_ai_provider', lambda *a, **kw: 'offline-capture')
    sections = _structural_sections()
    sections['environment'] += '\n\n' + _environment_additions()
    if scenario == 'none_and_tcc':
        sections['environment'] = sections['environment'].replace('NCA CCC', 'NCA CCC وNCA TCC')
    seed = '\n\n[SECTION]\n\n'.join(app._CANONICAL_SECTION_HEADINGS['ar'][key] + '\n' +
                                   sections[key].partition('\n')[2] for key in
                                   ('vision', 'pillars', 'environment', 'roadmap', 'kpis', 'confidence'))
    captured = []
    def transport(prompt, *args, **kwargs):
        captured.append(prompt)
        if len(captured) == 1:
            return seed
        raise _PromptBoundaryReached()

    monkeypatch.setattr(app, 'generate_ai_content', transport)
    with app.app.test_request_context('/api/generate-strategy', method='POST', json=context):
        session['user_id'] = 146
        with pytest.raises(_PromptBoundaryReached):
            app.api_generate_strategy()
    db.close()
    primary, recovery = captured
    marker = 'GAP_SOURCE_INPUTS_JSON:\n'
    for prompt in (primary, recovery):
        assert prompt.count(marker) == 1 and prompt.count(challenge) == prompt.count(extra) == 1
        sources = json.loads(prompt.split(marker)[1].splitlines()[0])
        assert sources['reported_controls'] == controls
        assert sources['additional_technology'] == [extra] and sources['reported_challenges'] == [challenge]
        assert sources['reported_structure'] == ([context['org_structure']] if context.get('org_structure') else [])
        assert 'غياب منظومة السياسات' not in prompt and 'غياب خطة الاستجابة للحوادث' not in prompt
        assert 'لا يوجد برنامج منظم لاكتشاف الثغرات' not in prompt
        assert 'الفجوات التقنية المشخّصة:' not in prompt
        assert sources['reported_diagnostic_gaps'] == ([finding, 'غياب الربط بين سجلي العينة']
                                                       if scenario == 'multiple_sources' else [])
        assert sources['diagnosed_gaps'] == ([prepass_finding] if scenario == 'multiple_sources' else [])
        assert sources['advisory_gaps'] == (['تباين مسارات التدقيق'] if scenario == 'legacy' else [])
        assert sources['advisory_summary'] == ([advisory_summary] if owned else [])
        assert bool(sources['advisory_answers']) == owned
        assert sources['missing_evidence'] == (['محضر إقرار القياس'] if owned else [])
        assert sources['unknowns'] == (['لم يوثق توقيت الاختبار'] if owned else [])
        assert sources['assumptions'] == (['فرضية نطاق العينة'] if owned else [])
        assert all(code in prompt.upper() for code in ('ECC', 'DCC', 'CCC'))
    assert all('اربط الملاحظة ومصدرها في الجملة نفسها' in prompt for prompt in (primary, recovery))
    assert all('لا تخمّن قيمة إلزامية ناقصة' in prompt for prompt in (primary, recovery))
    assert 'راجع القسم 4' in primary and 'راجع القسم 6' in primary
    assert 'أدلة أول 4 صفوف فقط' in recovery
    assert ('الوصول عن بُعد TCC' in recovery) == (scenario == 'none_and_tcc')
    assert ('أبلغت الجهة عن غياب هيكل تنظيمي معتمد' in recovery) == (scenario == 'none_and_tcc')
    assert 'عدم وجود CISO' not in recovery


def test_gap_sources_keep_separate_late_complete_facts_without_clipping_a_negation():
    import json
    from release_engine_v3.pr146_gap_sources import gap_source_prompt
    prefix = 'أداة سجل الاستثناءات ليست معتمدة'
    overlong = prefix + ' بعد' * 1800
    final = 'تم إقرار خطة التدقيق بعد الاجتماع.'
    result = json.loads(gap_source_prompt({
        'challenges': overlong + '. ' + final, 'technologies': ['منصة المراجعة'],
        'additional_tech': 'لم تُستكمل إجراءات الاستثناء.',
        'diagnostic_gaps': [{'name': 'تأخر توثيق نتائج الاختبار'}]}).splitlines()[-1])
    assert result['reported_challenges'] == [final]
    assert result['partial_fields'] == ['reported_challenges']
    assert result['reported_controls'] == ['منصة المراجعة']
    assert result['reported_diagnostic_gaps'] == [{'name': 'تأخر توثيق نتائج الاختبار'}]


def test_consulting_stages_plan_new_measures_before_guides():
    from release_engine_v3.pr146_provider_contract import (
        CCC_KPI_REQUIREMENT_AR, provider_section_contract,
    )
    kpis = provider_section_contract('kpis', new_kpi_table=True, kpi_main_only=True,
                                     selected_ccc=True)
    assert 'خطة الجدول الجديد' in kpis
    assert 'اجمع متابعة امتثال الضوابط المختارة في مؤشر واحد' in kpis
    assert 'لا تنشئ صفاً آخر يختلف فقط باسم الإطار أو المالك أو الدورية' in kpis
    assert CCC_KPI_REQUIREMENT_AR in kpis
    assert '#### دليل تقييم المؤشر رقم N:' not in kpis
    guides = provider_section_contract('kpis', first_guide_batch=True, selected_ccc=True)
    assert '#### دليل تقييم المؤشر رقم N:' in guides
    assert 'ستُطلب أدلة الصفوف الباقية على دفعات' in guides


def test_noncanonical_primary_keeps_existing_drafting_gap_context(contract_application, monkeypatch):
    primary = _capture_initial_prompt(contract_application, monkeypatch, _contract_context(generation_mode='drafting'))
    assert 'GAP_SOURCE_INPUTS_JSON' not in primary
    assert 'غياب منظومة السياسات' in primary and 'غياب خطة الاستجابة للحوادث' in primary


@pytest.mark.parametrize('reported,conclusion', [
    ('نحتاج إلى توحيد تصنيف الأصول، وتحديد مسؤوليات الوصول إلى السحابة.', 'unassessed'),
    ('الجهة تشغّل مركز SOC وتستخدم SIEM، لكن تنبيهات الفرع لا ترسل إلى المنصة.', 'partial'),
    ('أكد مسؤول الجهة عدم وجود منصة SIEM في فرع الشمال.', 'reported_absence'),
])
def test_canonical_gap_coverage_keeps_framework_obligations_separate_from_reported_control_state(
        structural_application, monkeypatch, reported, conclusion):
    import json
    app = structural_application
    context = _contract_context(technologies=['التشفير','النسخ الاحتياطي'],
                                challenges=reported, additional_tech='', org_structure='hybrid',
                                org_structure_is_none=True)
    primary = _capture_initial_prompt(app,monkeypatch,context)
    captured = []
    def capture(prompt, **kwargs):
        captured.append(prompt)
        raise _PromptBoundaryReached()
    monkeypatch.setattr(app, 'generate_ai_content', capture)
    # Exercise the actual cross-section coverage caller, narrowing the outstanding
    # coverage to one test family so the first outbound request belongs to gaps.
    monkeypatch.setattr(app, '_compute_missing_selected_framework_coverage',
                        lambda *args, **kw: [('ECC', 'monitoring', 'gaps')])
    with pytest.raises(_PromptBoundaryReached):
        app._convergence_cyber_framework_coverage_repair(
            {'gaps': ''}, 'ar','cyber',context,{},1)
    recovery, = captured
    for prompt in (primary, recovery):
        marker = 'GAP_SOURCE_INPUTS_JSON:\n'
        assert prompt.count(marker)==1
        sources=json.loads(prompt.split(marker,1)[1].splitlines()[0])
        assert sources['reported_challenges']==[reported]
        assert sources['reported_controls']==context['technologies']
        assert sources['diagnosed_gaps']==[] and sources['reported_structure']==['hybrid']
        assert ('عدم وجود منصة SIEM في فرع الشمال' in prompt) == (conclusion == 'reported_absence')
        assert ('تنبيهات الفرع لا ترسل' in prompt) == (conclusion == 'partial')
        assert 'بحاجة إلى تحقق' in prompt and 'التحقق من' in prompt
        assert 'صفوف فجوات فعلية' not in prompt and 'سياسات غير موجودة بعد' not in prompt
        assert 'لا يمكن تدريب' not in prompt and 'غياب إدارة الأمن السيبراني / CISO' not in prompt
        assert 'عدم وجود CISO' not in prompt
    assert 'مجالات تقنية للتحقق من تغطيتها: siem' not in primary
    assert 'Coverage defect' in recovery or 'coverage defect' in recovery
    assert 'موضوعات التغطية' in recovery and 'قاعدة تغطية الإطار المختار' not in recovery


def test_gap_repair_reuses_only_the_active_requests_owned_advisory_snapshot(
        structural_application, monkeypatch):
    import json
    from flask import g
    from release_engine_v3.pr146_gap_sources import gap_source_prompt

    app = structural_application
    context = _contract_context(org_structure='hybrid', technologies=['التشفير'],
                                challenges='تحتاج الجهة إلى التحقق من نطاق المراقبة.')
    assessment = 'أفاد مسؤول الفرع بتوقف إرسال تنبيهات الشبكة إلى SIEM في الموقع الغربي.'
    unrelated = 'قول غير موثوق من حقل داخلي في حمولة العميل.'
    context['pr146_gap_source_inputs'] = unrelated
    captured = []
    def capture(prompt, **kwargs):
        captured.append(prompt)
        raise _PromptBoundaryReached()

    monkeypatch.setattr(app, 'generate_ai_content', capture)
    for has_assessment in (True, False):
        with app.app.test_request_context('/api/generate-strategy', method='POST', json=context):
            if has_assessment:
                g.pr146_gap_source_inputs = gap_source_prompt(context,advisory={'gaps':[assessment]})
            with pytest.raises(_PromptBoundaryReached):
                _run_structural_repair(app, {'gaps':''}, 'gaps', context)
        prompt = captured[-1]
        assert unrelated not in prompt
        facts = json.loads(prompt.split('GAP_SOURCE_INPUTS_JSON:\n')[1].splitlines()[0])
        assert facts['advisory_gaps'] == ([assessment] if has_assessment else [])
        assert facts['reported_controls'] == ['التشفير']


@pytest.mark.parametrize('source,grounded', [
    ('تربط الحوكمة قرارات المالك والمزود بمسارات مساءلة وأدلة اعتماد شهرية.\n\n'
     'تربط المرونة اختبارات التعافي بمستوى الخدمة والأثر على العمليات عند الانقطاع.', True),
    ('تقرر اللجنة تأجيل الإطلاق حتى يعتمد مالك الخدمة نتائج اختبار التحويل. '
     'يقلل اختبار التعافي زمن التوقف عند انقطاع الخدمة.', True),
    ('تقرر اللجنة تأجيل الإطلاق حتى يعتمد مالك الخدمة نتائج اختبار التحويل.', False),
    ('يقلل اختبار التعافي زمن التوقف عند انقطاع الخدمة.', False),
    ('مأسسة الحوكمة وتعزيز المرونة بالتصميم هدف منهجي مذكور في هذا العرض.', False),
    ('### تقرر اللجنة إجراء اختبار التعافي وتوثيق نتائج القرار وخفض أثر الانقطاع على الخدمة\n'
     '| قرارات المالك والمساءلة | اختبار التعافي والأثر على العمليات |', False),
    ('قرار اعتماد الحوكمة المالك المساءلة سجل التوثيق نتائج العمل. '
     'الأثر على العمليات اختبار استعادة الاستمرارية عند انقطاع الخدمة.', False),
    ('مقدمة موجزة.\n\n<!-- تقرر اللجنة التفعيل بناء على نتائج الاختبار. '
     'يخفض اختبار التعافي أثر الانقطاع على الخدمات. -->', False),
])
def test_arabic_consulting_register_requires_decision_and_consequence_in_narrative(
        structural_application, source, grounded):
    app = structural_application
    sections = {'pillars': source}
    _, issues = app._audit_doc_quality(sections, 'technical', 'ar', 'consulting')
    assert ('consulting_register_missing' not in issues) == grounded
    # Thin content keeps its feedback. Even a stale flag cannot create facts.
    app._targeted_section_repair(sections, ['consulting_register_missing'], 'technical',
                                 'ar', 'cyber', 'NCA ECC', 'الجهة', '', '', 'consulting')
    assert sections['pillars'] == source
    assert ('consulting_register_missing' not in app._audit_doc_quality(
        sections, 'technical', 'ar', 'consulting')[1]) == grounded


def test_english_technical_consulting_register_keeps_existing_repair(structural_application):
    app = structural_application
    sections = {'pillars': 'The existing service material records the options reviewed in the workshop '
                           'and the notes furnished to senior leadership for discussion.'}
    assert 'consulting_register_missing' in app._audit_doc_quality(
        sections, 'technical', 'en', 'consulting')[1]
    app._targeted_section_repair(sections, ['consulting_register_missing'], 'technical',
                                 'en', 'cyber', 'NCA ECC', 'Sample', '', '', 'consulting')
    assert 'Consulting Insight:' in sections['pillars']
    assert 'consulting_register_missing' not in app._audit_doc_quality(
        sections, 'technical', 'en', 'consulting')[1]


def test_structured_maturity_keeps_source_when_named_zero_trust_control_is_cited(
        structural_application, monkeypatch):
    from release_engine_v3.canonical_strategy_document import CanonicalStrategyDocument
    from release_engine_v3.pr146_confidence_evidence import bind_provider_confidence

    source = _structural_confidence_fixture(trajectory=False).replace(
        'اختبار استعادة الخدمة', 'اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية')
    condition = 'اجتياز اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية وتوثيق نتائجه في سجل المراجعة'
    calls = []
    sections = {'confidence': source}
    monkeypatch.setattr(structural_application, 'generate_ai_content',
                        lambda *a, **kw: calls.append(1) or _bounded_maturity_reply(
                            intent='progress', verification_condition=condition))
    assert _run_structural_repair(structural_application, sections, 'confidence', _contract_context())
    updated = sections['confidence']
    assert updated.startswith(source + '\n\n') and condition in updated[len(source):]
    result = CanonicalStrategyDocument()
    assert bind_provider_confidence(updated, 'ar', result) == updated
    assert result.confidence_score == '78%' and len(result.risk_register) == 6 and calls == [1]


@pytest.mark.parametrize(('suffix', 'category'), [
    ('؛ مع توثيق آلية التدقيق', 'format'),
    (' ورفع درجة الثقة إلى ٩٠٪', 'confidence_rewrite'),
    (' ورفع درجة الثقة الصفرية إلى ٩٠٪', 'confidence_rewrite'),
    (' عند بلوغ مستوى النضج الحالي الرابع', 'level_rewrite'),
    (' خلال ٩ أشهر', 'extra_duration'),
    (' والمصدر غير محدد', 'placeholder'),
    (' وقد تم بالفعل التحقق', 'completion_claim'),
])
def test_structured_maturity_diagnostics_never_log_provider_text(caplog, suffix, category):
    import logging
    from release_engine_v3.pr146_maturity import ProjectionError, _structured_projection, projection_facts

    condition = 'مراجعة سجل اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية' + suffix
    with caplog.at_level(logging.WARNING, logger='release_engine_v3.pr146_maturity'):
        with pytest.raises(ProjectionError, match=':condition_content$'):
            _structured_projection(
                _bounded_maturity_reply(intent='progress', verification_condition=condition),
                projection_facts('مستوى النضج الحالي الثاني.'),
                {'risk:1': ('اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية',)})
    assert [r.getMessage() for r in caplog.records] == [
        'maturity_projection_condition_rejected category=' + category]
    assert condition not in caplog.text


def test_structured_maturity_refuses_zero_trust_not_in_the_cited_source():
    from release_engine_v3.pr146_maturity import ProjectionError, _structured_projection, projection_facts

    condition = 'مراجعة سجل اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية'
    with pytest.raises(ProjectionError, match=':condition_content$'):
        _structured_projection(
            _bounded_maturity_reply(intent='progress', verification_condition=condition),
            projection_facts('مستوى النضج الحالي الثاني.'),
            {'risk:1': ('اختبار استعادة الخدمة',),
             'risk:2': ('التدقيق على ضوابط الثقة الصفرية',)})


@pytest.mark.parametrize(('condition', 'reason'), [
    ('اجتياز اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية NCA DCC وتوثيق نتائجه في سجل المراجعة', None),
    ('اجتياز اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية NCA DCC ورفع درجة الثقة إلى ٩٠٪', 'condition_content'),
    ('توثيق ضوابط الثقة الصفرية وفق NCA DCC ومراجعة سجلات المحاصيل', 'condition_content'),
    ('اجتياز اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية NCA CCC وتوثيق نتائجه', 'condition_content'),
])
def test_structured_maturity_framework_citation_needs_local_zero_trust_action(condition, reason):
    from release_engine_v3.pr146_maturity import ProjectionError, _structured_projection, projection_facts

    facts = projection_facts('مستوى النضج الحالي الثاني.')
    refs = {'framework:NCA DCC': ('NCA DCC',),
            'risk:1': ('اختبار استعادة الخدمة وفق ضوابط الثقة الصفرية',)}
    reply = _bounded_maturity_reply(intent='progress', evidence_ref='framework:NCA DCC',
                                   verification_condition=condition)
    if reason:
        with pytest.raises(ProjectionError, match=':' + reason + '$'):
            _structured_projection(reply, facts, refs)
    else:
        addition = _structured_projection(reply, facts, refs)
        assert 'المستوى 3 خلال 18 شهراً' in addition and condition in addition


def test_scope_repair_adds_missing_awareness_without_demoting_valid_eighth_goal():
    from release_engine_v3.pr146_objective_scope import merge_objective_scope, plan_objective_scope
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    lines = _contract_sections()['vision'].splitlines()
    i = next(i for i, line in enumerate(lines) if line.startswith('| 6 |'))
    lines[i] = ('| 6 | رفع تغطية مراجعة عقود غيم-73 الحرجة | '
                '90% من عقود الخدمات الحرجة ضمن سجل مراجعة الجهة | '
                'إثبات مراجعة شروط الضمان التعاقدية | 12 شهراً |')
    source = '\n'.join(lines).replace('متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '95%')
    codes = provider_section_contract_defects('vision', source)
    plan = plan_objective_scope(source, codes, 8)
    assert plan and plan.scope_ids == ('3',) and plan.awareness_id == '9'
    reply = {
        'scopes': [{'id': '3', 'scope': 'من إجمالي سجلات اختبار كشف الحوادث الحرجة',
                    'proposed_measure': None}],
        'awareness': {'id': '9', 'objective': 'رفع تغطية التدريب والتوعية الأمنية',
                      'target': '90% من موظفي الخدمات الحرجة يجتازون تقييم التوعية في سجل التدريب',
                      'rationale': 'الحد من أخطاء التعامل مع رسائل التصيد في غيم-73',
                      'timeframe': '12 شهراً'},
    }
    output = merge_objective_scope(plan, json.dumps(reply, ensure_ascii=False))
    assert not provider_section_contract_defects('vision', output)
    assert lines[i] in output
    assert 'مقترح داعم للأهداف الاستراتيجية' not in output


def test_objective_words_inside_data_rows_do_not_reset_the_header():
    from release_engine_v3.document_quality_spec import _parse_so_table_rows
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    source = _contract_sections()['vision']
    lines = source.splitlines()
    i = next(i for i, line in enumerate(lines) if line.startswith('| 8 |'))
    cells = lines[i].split('|')
    assert len(cells) == 7
    cells[4] = ' يتطلب إثبات الهدف في سجل نتائج الاختبار المعتمد '
    lines[i] = '|'.join(cells)
    changed = '\n'.join(lines)
    assert len(_parse_so_table_rows(changed)) == 8
    assert provider_section_contract_defects('vision', changed) == []


@pytest.mark.parametrize('scenario', ['first_valid', 'dcc_slot_recovers', 'dcc_slot_invalid',
                                      'scope_invalid', 'dcc_budget_already_spent'])
def test_joint_vision_preserves_valid_parts_and_repairs_one_rejected_slot(
        contract_application, monkeypatch, scenario):
    from release_engine_v3.pr146_objective_scope import objective_scope_prompt
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    sections = _contract_sections()
    source = sections['vision'].replace('متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '≤ 12 دقيقة')
    lines = source.splitlines()
    for number, replacement in {
        6: '| 6 | مراجعة العقود الحرجة لخدمات غيم-73 | 90% من عقود الخدمات ضمن سجل مراجعة الجهة | توثيق الأدلة التعاقدية والقرارات | 6 أشهر |',
        8: '| 8 | رفع امتثال NCA DCC غيم-73 | 85% من ضوابط NCA DCC المنطبقة لها إثبات في سجل اختبارات حماية البيانات | ضبط نطاق الأدلة المنطبقة | 6 أشهر |',
    }.items():
        j = next(i for i, line in enumerate(lines) if line.startswith(f'| {number} |'))
        lines[j] = replacement
    sections['vision'] = source = '\n'.join(lines)
    assert set(provider_section_contract_defects('vision', source)) == {
        'so_required_family_missing:awareness_training',
        'so_required_family_missing:data_protection_dcc',
        'so_target_without_scope', 'so_duplicate_family:framework_compliance',
    }
    calls = []
    slot_calls = []
    input_fact = 'سجل الاختبار DR-01 يحصر خمس خدمات في العينة، ولا توجد نتائج خارجها.'
    context = _contract_context(challenges=input_fact)
    if scenario == 'dcc_budget_already_spent':
        context['_pr146_dcc_objective_slot_retry_used'] = True

    def fake_model(**kwargs):
        plan = kwargs['objective_scope']
        calls.append(plan)
        assert plan.scope_ids == ('3',) and plan.compliance_ids == ('2', '8')
        assert (plan.awareness_id, plan.dcc_id) == ('9', '10')
        assert '"data_protection"' in objective_scope_prompt(plan, 'غيم-73', 'joint')
        return json.dumps({
            'scopes': [{'id': '3', 'scope': ('غير محدد' if scenario == 'scope_invalid' else
                                 'متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات'),
                        'proposed_measure': None}],
            'awareness': {'id': '9', 'objective': 'رفع فاعلية التدريب والتوعية الأمنية',
                          'target': '90% من موظفي الخدمات الحرجة يجتازون تقييم التوعية في سجل التدريب',
                          'rationale': 'معالجة ضعف توثيق التدريب لدى مشغلي الخدمات',
                          'timeframe': '12 شهراً'},
            'data_protection': {'id': '10',
                                'objective': ('رفع امتثال NCA DCC' if scenario != 'first_valid' else
                                              'رفع تغطية تصنيف البيانات الحساسة'),
                                'target': '95% من مجموعات البيانات الحساسة مصنفة في جرد الجهة',
                                'rationale': 'ربط سجلات التصنيف بمالكي البيانات الحساسة',
                                'timeframe': '6 أشهر'},
        }, ensure_ascii=False)

    def retry_dcc(prompt, **kwargs):
        slot_calls.append(prompt)
        assert prompt.startswith('PR146_OBJECTIVE_DCC_SLOT_RETRY\n')
        assert kwargs.get('structured_dcc_objective') is True
        assert input_fact in prompt and 'استخدم رقم الصف 10' in prompt
        assert 'رفع فاعلية التدريب والتوعية الأمنية' not in prompt
        row = {'row_num': 10, 'objective': 'رفع تغطية تصنيف البيانات الحساسة',
               'target': '95% من مجموعات البيانات الحساسة مصنفة في جرد الجهة',
               'rationale': 'ربط سجلات التصنيف بمالكي البيانات الحساسة', 'timeframe': '6 أشهر'}
        if scenario == 'dcc_slot_invalid':
            row['row_num'] = 8
        return json.dumps(row, ensure_ascii=False)

    monkeypatch.setattr(contract_application, 'ai_repair_strategy_section', fake_model)
    monkeypatch.setattr(contract_application, 'generate_ai_content', retry_dcc)
    rejected = {'dcc_slot_invalid': 'objective_scope_dcc_slot_identity',
                'scope_invalid': 'objective_scope_row_invalid:scope_arabic_word_floor',
                'dcc_budget_already_spent': 'objective_scope_data_protection_invalid'}
    if scenario in rejected:
        with pytest.raises(contract_application.RepairError, match=rejected[scenario]):
            _run_contract_synth(contract_application, 'vision', sections, context)
        assert sections['vision'] == source
    else:
        result = _run_contract_synth(contract_application, 'vision', sections, context)
        assert result['rebuilt'] and result['total_after'] == 9
        updated = sections['vision']
        assert provider_section_contract_defects('vision', updated) == []
        for n in (1, 4, 5, 6, 7):
            assert next(l for l in lines if l.startswith(f'| {n} |')) in updated
        assert '≤ 12 دقيقة (متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات)' in updated
        assert '95% من الضوابط المختارة' in updated and '85% من ضوابط NCA DCC' in updated
    assert len(calls) == 1
    assert len(slot_calls) == int(scenario in ('dcc_slot_recovers', 'dcc_slot_invalid'))


@pytest.mark.parametrize(('title','description','status','controls','repairable'), [
    ('التحقق من فعالية النسخ الاحتياطي والاستعادة',
     'فعالية النسخ الاحتياطي والاستعادة غير محددة.', 'بحاجة إلى تحقق',
     ['النسخ الاحتياطي والاستعادة'], True),
    ('التحقق من تغطية التشفير',
     'تغطية التشفير غير محددة.', 'بحاجة إلى تحقق', ['التشفير'], True),
    ('التحقق من تغطية النسخ الاحتياطي والاستعادة',
     'فعالية النسخ الاحتياطي والاستعادة غير محددة.', 'بحاجة إلى تحقق',
     ['النسخ الاحتياطي والاستعادة'], False),
    ('التحقق من فعالية النسخ الاحتياطي والاستعادة',
     'فعالية النسخ الاحتياطي والاستعادة غير محددة.', 'مفتوح - مؤكد',
     ['النسخ الاحتياطي والاستعادة'], False),
    ('التحقق من فعالية النسخ الاحتياطي والاستعادة',
     'فعالية النسخ الاحتياطي والاستعادة غير محددة.', 'بحاجة إلى تحقق', ['التشفير'], False),
    ('التحقق من فعالية النسخ الاحتياطي والاستعادة',
     'فعالية النسخ الاحتياطي والاستعادة غير محددة؛ المتابعة مع مالك الخدمة.',
     'بحاجة إلى تحقق', ['النسخ الاحتياطي والاستعادة'], False),
])
def test_reported_control_unknown_requires_exact_subject_and_dimension(
        title, description, status, controls, repairable):
    import json
    from release_engine_v3.pr146_gap_placeholders import (
        apply_gap_actions, bind_reported_coverage_questions, gap_markers,
    )
    source = (
        '## 4. تحليل الفجوات\r\n\r\n'
        '| # | الفجوة | الوصف | الأولوية | الحالة |\r\n'
        '|---|---|---|---|---|\r\n'
        '| 1 | حماية البيانات | فحص نتائج العينة وفق السجل المعتمد. | متوسطة | مفتوح - مؤكد |\r\n'
        f'| 2 | {title} | {description} | عالية | {status} |\r\n'
    )
    slot, = bind_reported_coverage_questions(source, gap_markers(source), controls)
    assert slot['editable'] is repairable
    if not repairable:
        return

    def reply(action):
        return json.dumps({'repairs': [{'id': slot['id'], 'verification_action': action}]})

    if 'فعالية' in title:
        with pytest.raises(ValueError, match='gap_placeholder_action_not_bound_to_dimension'):
            apply_gap_actions(source, [slot], reply(
                'مراجعة سجل النسخ الاحتياطي والاستعادة وتوثيق نتيجة التحقق'))
        action = 'فحص سجل اختبار فعالية النسخ الاحتياطي والاستعادة وتوثيق نتيجة التحقق'
    else:
        action = 'مراجعة سجل تغطية التشفير وتوثيق نتيجة التحقق'
    result = apply_gap_actions(source, [slot], reply(action))
    assert result == source.replace(description.removesuffix('.'), 'إجراء تحقق مقترح: ' + action)
    assert not gap_markers(result)
