"""Offline proofs for bounded, source-preserving missing-guide completion."""

from __future__ import annotations

import json

import pytest

from release_engine_v3.pr146_gap_guides import (
    GapGuideError,
    collapse_blank_lines_preserving_gap_guides,
    complete_missing_gap_guides,
    inspect_gap_guides,
)


def _main(count=14, *, lang='ar'):
    names = {str(i): (f'فجوة سحابية مستقلة {i}' if lang == 'ar'
                      else f'Independent cloud gap {i}') for i in range(1, count + 1)}
    header = ('# | الفجوة | الوصف | الأولوية | الحالة' if lang == 'ar'
              else '# | Gap | Description | Priority | Status')
    source = '## 4. تحليل الفجوات\n\n| ' + header + ' |\n|---|---|---|---|---|\n'
    source += '\n'.join(f'| {i} | {name} | وصف مصدر مستقل NCA CCC {i} | عالية | مفتوحة |'
                        for i, name in names.items())
    return source, names


def _guide(gap_id, name, *, steps=4, lang='ar', verb='تنفيذ'):
    heading = (f'#### دليل {verb} الفجوة رقم {gap_id}: {name}' if lang == 'ar'
               else f'#### Gap #{gap_id} Implementation Guide: {name}')
    header = ('الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج' if lang == 'ar'
              else 'Step | Action | Owner | Timeframe | Output')
    rows = '\n'.join(
        f'| {i} | اختبار ضابط NCA CCC {gap_id}.{i} | مالك سحابي {gap_id} | '
        f'الأسبوع {i} | سجل تحقق مصدر {gap_id}.{i} |'
        for i in range(1, steps + 1))
    return heading + '\n\n| ' + header + ' |\n|---|---|---|---|---|\n' + rows


def _requested(prompt):
    return json.loads(prompt.split('REQUESTED_GAPS_JSON:\n', 1)[1])


def _provider(calls, *, lang='ar'):
    def generate(prompt):
        rows = _requested(prompt)
        calls.append(rows)
        return '\n\n'.join(_guide(row['gap_id'], row['gap_name'], lang=lang) for row in rows)
    return generate


@pytest.mark.parametrize('verb', ['تنفيذ', 'معالجة'])
@pytest.mark.parametrize('steps', [1, 3, 'observed'],
                         ids=['existing-one-step', 'existing-three-steps', 'ten-guides-52-steps'])
def test_completeness_accepts_structurally_valid_guide_synonyms(verb, steps):
    from release_engine_v3.rel32_complete_strategy_compiler import (
        evaluate_rel32_final_strategy_completeness,
    )

    main, names = _main(10)
    counts = [5] * 8 + [6] * 2 if steps == 'observed' else [steps] * 10
    source = main + '\n\n' + '\n\n'.join(
        _guide(gap_id, name, verb=verb, steps=count)
        for (gap_id, name), count in zip(names.items(), counts))
    sections = {'gaps': source}
    before = dict(sections)
    coverage = inspect_gap_guides(source)
    assert coverage.complete and [guide.step_count for guide in coverage.guides] == counts
    result = evaluate_rel32_final_strategy_completeness(
        sections, lang='ar', domain='cyber')
    assert 'gaps:gap_table' in result['sections_present_after']
    assert 'gaps:gap_guides' in result['sections_present_after']
    assert 'gaps:gap_guides' not in result['missing_sections_after']
    assert not result['saved_content_complete']  # Other mandatory sections are absent.
    assert sections == before
    assert inspect_gap_guides(sections['gaps']).valid_guide_blocks == coverage.valid_guide_blocks


@pytest.mark.parametrize('defect', [
    'missing_guide', 'heading_only', 'no_steps', 'empty_action', 'empty_owner',
    'empty_timeframe', 'empty_output', 'wrong_timeframe_header', 'wrong_name',
    'unknown_id', 'duplicate_guide', 'duplicate_main_id',
])
def test_completeness_synonym_fallback_rejects_invalid_guide_coverage(defect):
    from release_engine_v3.rel32_complete_strategy_compiler import (
        evaluate_rel32_final_strategy_completeness,
    )

    main, names = _main(10)
    guides = [_guide(gap_id, name, steps=1) for gap_id, name in names.items()]
    if defect == 'missing_guide':
        guides.pop()
    elif defect == 'heading_only':
        guides[0] = guides[0].split('\n', 1)[0]
    elif defect == 'no_steps':
        guides[0] = _guide('1', names['1'], steps=0)
    elif defect.startswith('empty_'):
        field = {'empty_action': 'اختبار ضابط NCA CCC 1.1',
                 'empty_owner': 'مالك سحابي 1',
                 'empty_timeframe': 'الأسبوع 1',
                 'empty_output': 'سجل تحقق مصدر 1.1'}[defect]
        guides[0] = guides[0].replace(field, '—', 1)
    elif defect == 'wrong_timeframe_header':
        guides[0] = guides[0].replace('الإطار الزمني', 'الإطار المرتبط', 1)
    elif defect == 'wrong_name':
        guides[0] = guides[0].replace(names['1'], 'فجوة أخرى غير مقبولة', 1)
    elif defect == 'unknown_id':
        guides[0] = guides[0].replace('رقم 1:', 'رقم 999:', 1)
    elif defect == 'duplicate_guide':
        guides.append(guides[0])
    elif defect == 'duplicate_main_id':
        main = main.replace('| 2 |', '| 1 |', 1)
    source = main + '\n\n' + '\n\n'.join(guides)
    assert not inspect_gap_guides(source).complete
    sections = {'gaps': source}
    result = evaluate_rel32_final_strategy_completeness(sections, lang='ar', domain='cyber')
    assert 'gaps:gap_guides' in result['missing_sections_after']
    assert 'rel32_mandatory_section_missing:gaps:gap_guides' in result['blocking_errors']
    assert sections == {'gaps': source}


@pytest.mark.parametrize('lang,domain', [
    ('ar', 'data'), ('ar', 'dt'), ('ar', 'ai'), ('ar', 'erm'), ('ar', 'global'),
    ('ar', ''), ('en', 'cyber'),
])
def test_completeness_synonym_fallback_keeps_other_contexts_unchanged(lang, domain):
    from release_engine_v3.rel32_complete_strategy_compiler import (
        evaluate_rel32_final_strategy_completeness,
        filter_rel32_stale_blocking_errors, refine_stale_legacy_issues_after_final_compile,
    )

    main, names = _main(10)
    source = main + '\n\n' + '\n\n'.join(
        _guide(gap_id, name, steps=1) for gap_id, name in names.items())
    assert inspect_gap_guides(source).complete
    result = evaluate_rel32_final_strategy_completeness(
        {'gaps': source}, lang=lang, domain=domain)
    assert 'gaps:gap_guides' in result['missing_sections_after']
    kept, cleared = refine_stale_legacy_issues_after_final_compile(
        {'gaps': source}, ['gap_guidance_missing'], lang=lang, completeness=result)
    assert kept == ['gap_guidance_missing'] and cleared == []
    blocker = 'final_quality_gate_failed:gap_guidance_missing'
    kept, cleared = filter_rel32_stale_blocking_errors(
        [blocker], {'gaps': source}, lang=lang, completeness=result)
    assert kept == [blocker] and cleared == []


@pytest.mark.parametrize('lang,domain', [
    ('ar', 'cyber'), ('ar', 'data'), ('en', 'cyber'), ('en', 'data'),
])
def test_completeness_keeps_existing_catalog_and_english_guide_acceptance(lang, domain):
    from release_engine_v3.rel32_complete_strategy_compiler import (
        evaluate_rel32_final_strategy_completeness,
    )

    main, names = _main(10, lang=lang)
    # The catalog path historically emits five one-step تطبيق guides.
    source = main + '\n\n' + '\n\n'.join(
        _guide(gap_id, name, steps=1, lang=lang, verb='تطبيق')
        for gap_id, name in list(names.items())[:5])
    assert not inspect_gap_guides(source, lang=lang).complete
    result = evaluate_rel32_final_strategy_completeness(
        {'gaps': source}, lang=lang, domain=domain)
    assert 'gaps:gap_guides' in result['sections_present_after']


@pytest.mark.parametrize('verb', ['تنفيذ', 'معالجة'])
def test_completeness_full_provider_compile_preserves_synonym_source(verb):
    from copy import deepcopy
    from release_engine_v3.rel32_complete_strategy_compiler import (
        compile_complete_cyber_ar_technical_strategy,
        filter_rel32_stale_blocking_errors, refine_stale_legacy_issues_after_final_compile,
    )
    from tests.fixtures.pr146_provider_strategy import SELECTED_FRAMEWORKS, provider_sections

    source = provider_sections()
    source['gaps'] = source['gaps'].replace('دليل تطبيق الفجوة', f'دليل {verb} الفجوة')
    before = deepcopy(source)
    accepted = inspect_gap_guides(source['gaps'])
    assert accepted.complete
    result = compile_complete_cyber_ar_technical_strategy(source, request_context={
        'lang': 'ar', 'domain': 'cyber', 'generation_mode': 'consulting',
        'selected_frameworks': list(SELECTED_FRAMEWORKS),
        'flags': {'rel3': True, 'rel31': True, 'rel32': True},
    })
    # Completeness must not clear the independent Arabic wording gate.
    other_blockers = ['rel32_dqs:arabic_canonical_invalid'] if verb == 'معالجة' else []
    assert result.blocking_errors == other_blockers
    assert result.passed == (not other_blockers)
    completeness = result.diagnostics['final_strategy_completeness']
    assert completeness['saved_content_complete']
    assert completeness['missing_sections_after'] == []
    assert source == before
    assert inspect_gap_guides(result.legacy_sections['gaps']).valid_guide_blocks == (
        accepted.valid_guide_blocks)
    issues = ['gap_guidance_missing']
    kept, cleared = refine_stale_legacy_issues_after_final_compile(
        result.legacy_sections, issues, lang='ar', completeness=completeness)
    assert kept == [] and cleared == issues
    stale = 'final_quality_gate_failed:gap_guidance_missing'
    blockers = other_blockers + [stale]
    kept, cleared = filter_rel32_stale_blocking_errors(
        blockers, result.legacy_sections, lang='ar', completeness=completeness)
    assert kept == other_blockers and cleared == [stale]


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('line_ending', ['\n', '\r\n'])
def test_blank_line_cleanup_preserves_guide_bytes_and_cleans_exterior(lang, line_ending):
    main, names = _main(1, lang=lang)
    heading, table = _guide('1', names['1'], steps=1, lang=lang).split('\n\n', 1)
    narrative = ('سياق المصدر الذي يجب الاحتفاظ به حرفياً.' if lang == 'ar'
                 else 'Authored source context that must remain verbatim.')
    guide = (heading + '  \n\n\n\n' + narrative + '  \n\n\n'
             + table.replace('\n', '  \n') + '  ').replace('\n', line_ending)
    source = ('\n\n\n' + main + '\n\n\n\n' + guide
              + '\n\n\n\n---\n\n\n\n### Notes\n\n\n\nOutside the guide.\n\n\n')
    expected = ('\n\n' + main + '\n\n' + guide
                + '\n\n---\n\n### Notes\n\nOutside the guide.\n\n')
    before = inspect_gap_guides(source, lang=lang)
    assert before.complete
    assert before.guides[0].raw == guide
    assert before.guides[0].step_count == 1

    cleaned = collapse_blank_lines_preserving_gap_guides(source, lang=lang)

    assert cleaned == expected
    after = inspect_gap_guides(cleaned, lang=lang)
    assert after.complete
    assert after.valid_guide_blocks == before.valid_guide_blocks
    assert tuple(row.raw for row in after.rows) == tuple(row.raw for row in before.rows)
    assert collapse_blank_lines_preserving_gap_guides(cleaned, lang=lang) == cleaned


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_blank_line_cleanup_preserves_valid_guides_with_partial_coverage(lang):
    main, names = _main(3, lang=lang)
    valid = _guide('1', names['1'], steps=1, lang=lang).replace('\n\n', '\n\n\n', 1)
    partial = _guide('2', names['2'], steps=2, lang=lang).replace('مالك سحابي 2', '—', 1)
    partial = partial.replace('\n\n', '\n\n\n', 1)
    source = main + '\n\n\n' + valid + '\n\n\n' + partial
    before = inspect_gap_guides(source, lang=lang)
    assert before.main_rows_valid and not before.fatal_errors
    assert before.valid_guide_ids == ('1',)
    assert before.missing_guide_ids == ('2', '3')
    assert before.guides[1].step_count == 1 and not before.guides[1].valid

    cleaned = collapse_blank_lines_preserving_gap_guides(source, lang=lang)

    assert cleaned == main + '\n\n' + valid + '\n\n' + partial.replace('\n\n\n', '\n\n')
    after = inspect_gap_guides(cleaned, lang=lang)
    assert after.valid_guide_blocks == before.valid_guide_blocks
    assert after.missing_guide_ids == before.missing_guide_ids
    assert after.errors == before.errors
    assert collapse_blank_lines_preserving_gap_guides(cleaned, lang=lang) == cleaned


@pytest.mark.parametrize('malformation', [
    'duplicate_main_id', 'unknown_guide_id', 'mismatched_name',
    'duplicate_guide_id', 'malformed_heading', 'incomplete_action',
])
def test_blank_line_cleanup_keeps_legacy_behavior_for_untrusted_guides(malformation):
    main, names = _main(2)
    guide = _guide('1', names['1'], steps=1).replace('\n\n', '\n\n\n', 1)
    if malformation == 'duplicate_main_id':
        main = main.replace('| 2 |', '| 1 |', 1)
    elif malformation == 'unknown_guide_id':
        guide = guide.replace('رقم 1:', 'رقم 9:', 1)
    elif malformation == 'mismatched_name':
        guide = guide.replace(names['1'], 'اسم غير مطابق', 1)
    elif malformation == 'duplicate_guide_id':
        guide += '\n\n\n' + guide
    elif malformation == 'malformed_heading':
        guide = guide.replace('#### ', '## ', 1)
    else:
        guide = guide.replace('مالك سحابي 1', '—', 1)
    source = '\n\n\n' + main + '\n\n\n' + guide + '\n\n\n'
    coverage = inspect_gap_guides(source)
    assert coverage.errors
    assert coverage.fatal_errors or not coverage.valid_guide_ids

    cleaned = collapse_blank_lines_preserving_gap_guides(source)

    assert cleaned == source.replace('\n\n\n', '\n\n')
    assert '\n\n\n' not in cleaned
    assert inspect_gap_guides(cleaned).errors == coverage.errors
    assert collapse_blank_lines_preserving_gap_guides(cleaned) == cleaned


@pytest.mark.parametrize('source,expected', [
    ('', ''),
    ('A\n\n\n\nB\n\n\n', 'A\n\nB\n\n'),
])
def test_blank_line_cleanup_without_gap_guides_uses_existing_behavior(source, expected):
    assert collapse_blank_lines_preserving_gap_guides(source) == expected


@pytest.mark.parametrize('existing_steps,verb', [(1, 'تنفيذ'), (3, 'تطبيق'), (3, 'معالجة')])
def test_existing_complete_guides_keep_established_acceptance_and_exact_bytes(existing_steps, verb):
    main, names = _main(1)
    source = main + '\n\n' + _guide('1', names['1'], steps=existing_steps, verb=verb)
    source = source.replace('\n', '\r\n') + '  \r\n'
    result = complete_missing_gap_guides(
        source, generate=lambda prompt: pytest.fail('complete source must not call provider'),
        max_calls=0)
    assert result.markdown == source
    assert result.calls_used == 0
    assert result.completed_ids == ()
    assert result.coverage.complete


@pytest.mark.parametrize('closing_hashes', ['', ' ###'])
def test_literal_trailing_hash_in_gap_name_is_preserved(closing_hashes):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    main, names = _main(1, lang='en')
    name = 'Controls for C#'
    main = main.replace(names['1'], name)
    guide = _guide('1', name, steps=1, lang='en')
    guide = guide.replace('\n\n', closing_hashes + '\n\n', 1)
    source = main + '\n\n' + guide
    _, actions, errors = _canonicalize_provider_tables(source, 'gap_action', lang='en')
    assert len(actions) == 1 and not errors
    result = complete_missing_gap_guides(
        source, lang='en', max_calls=0,
        generate=lambda prompt: pytest.fail('accepted source must not call provider'))
    assert result.markdown == source
    assert result.calls_used == 0
    assert result.coverage.complete


@pytest.mark.parametrize('lang,main_header,action_header', [
    ('en', '# | Gap name | Description details | Priority level | Status',
     'Step number | Action details | Owner | Timeframe | Output'),
    ('ar', '# | الفجوة | وصف الفجوة | أولوية المعالجة | حالة المعالجة',
     'رقم الخطوة | تفاصيل الإجراء | الجهة المسؤولة | الإطار الزمني للتنفيذ | المخرج المتوقع'),
])
def test_canonical_existing_header_aliases_keep_exact_bytes_without_calls(lang, main_header, action_header):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    main, names = _main(1, lang=lang)
    canonical_main = ('# | الفجوة | الوصف | الأولوية | الحالة' if lang == 'ar'
                      else '# | Gap | Description | Priority | Status')
    canonical_action = ('الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج' if lang == 'ar'
                        else 'Step | Action | Owner | Timeframe | Output')
    guide = _guide('1', names['1'], steps=1, lang=lang).replace(canonical_action, action_header)
    source = (main.replace(canonical_main, main_header) + '\n\n' + guide).replace('\n', '\r\n') + '  \r\n'
    for schema in ('gap_main', 'gap_action'):
        _, rows, errors = _canonicalize_provider_tables(source, schema, lang=lang)
        assert len(rows) == 1 and not errors
    result = complete_missing_gap_guides(
        source, lang=lang, max_calls=0,
        generate=lambda prompt: pytest.fail('accepted aliases must not call provider'))
    assert result.markdown == source
    assert result.calls_used == 0
    assert result.coverage.complete


def test_existing_header_alias_compatibility_cannot_bind_framework_as_timeframe():
    main, names = _main(1)
    source = main + '\n\n' + _guide('1', names['1']).replace('الإطار الزمني', 'الإطار المرتبط')
    coverage = inspect_gap_guides(source)
    assert not coverage.complete
    assert coverage.missing_guide_ids == ('1',)
    assert 'guide_schema_invalid:1' in coverage.errors


@pytest.mark.parametrize('first_level,second_level', [(3, 4), (4, 6)])
def test_existing_guides_with_different_heading_levels_are_preserved_without_calls(first_level, second_level):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables

    main, names = _main(2, lang='en')
    first = _guide('1', names['1'], lang='en').replace('####', '#' * first_level, 1)
    second = _guide('2', names['2'], lang='en').replace('####', '#' * second_level, 1)
    source = main + '\n\n' + first + '\n\n' + second
    _, rows, errors = _canonicalize_provider_tables(source, 'gap_action', lang='en')
    assert len(rows) == 8 and not errors
    result = complete_missing_gap_guides(
        source, lang='en', max_calls=0,
        generate=lambda prompt: pytest.fail('accepted guides must not call provider'))
    assert result.markdown == source
    assert result.calls_used == 0
    assert result.coverage.valid_guide_ids == ('1', '2')
    assert result.coverage.complete


@pytest.mark.parametrize('existing_count', [8, 9])
def test_observed_fourteen_row_case_requests_only_missing_ids_and_preserves_every_source_cell(existing_count):
    main, names = _main()
    accepted = '\n\n'.join(_guide(str(i), names[str(i)], steps=3, verb='تطبيق')
                             for i in range(1, existing_count + 1))
    source = main + '\n\n' + accepted + '\n'
    calls = []
    result = complete_missing_gap_guides(
        source, generate=_provider(calls),
        context={'selected_frameworks': ['NCA ECC', 'NCA DCC', 'NCA CCC']})
    expected = tuple(str(i) for i in range(existing_count + 1, 15))
    assert result.calls_used == 2
    assert result.completed_ids == expected
    assert [row['gap_id'] for batch in calls for row in batch] == list(expected)
    assert all(1 <= len(batch) <= 4 for batch in calls)
    assert result.markdown.startswith(source)
    assert inspect_gap_guides(result.markdown).complete
    assert result.coverage.gap_ids == tuple(str(i) for i in range(1, 15))
    assert [row.raw for row in result.coverage.rows] == [row.raw for row in inspect_gap_guides(source).rows]
    assert all(block.raw in result.markdown for block in inspect_gap_guides(source).guides)


def test_fourteen_missing_guides_fit_four_calls_and_canonical_schema():
    source, _ = _main()
    calls = []
    result = complete_missing_gap_guides(source, generate=_provider(calls))
    assert [len(batch) for batch in calls] == [4, 4, 4, 2]
    assert result.calls_used == 4
    assert result.markdown.startswith(source)
    assert result.coverage.complete
    assert all(guide.step_count == 4 for guide in result.coverage.guides)
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    assert 'gaps' not in validate_provider_strategy_sections({'gaps': result.markdown})


@pytest.mark.parametrize('count,max_calls', [(17, 4), (5, 1), (1, 0)])
def test_insufficient_budget_refuses_before_spending_any_call(count, max_calls):
    source, _ = _main(count)
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(
            source, max_calls=max_calls,
            generate=lambda prompt: pytest.fail('budget must be checked before a call'))
    assert caught.value.code == 'gap_guide_call_budget_exceeded'
    assert caught.value.calls_used == 0
    assert caught.value.pending_ids == tuple(str(i) for i in range(1, count + 1))


def test_only_incomplete_known_block_is_replaced_and_adjacent_valid_block_is_untouched():
    main, names = _main(2)
    bad = f'#### دليل تنفيذ الفجوة رقم 1: {names["1"]}\n\n| الخطوة | الإجراء | المسؤول |\n|---|---|---|\n| 1 | اختبار | مالك |'
    accepted = _guide('2', names['2'], steps=3, verb='معالجة')
    source = main + '\n\n' + bad + '\n\n---\n\n' + accepted + '\n'
    before = inspect_gap_guides(source)
    assert before.main_rows_valid
    assert before.missing_guide_ids == ('1',)
    calls = []
    result = complete_missing_gap_guides(source, generate=_provider(calls))
    assert result.coverage.complete
    assert result.markdown.startswith(main)
    assert accepted in result.markdown
    assert bad not in result.markdown
    assert [row['gap_id'] for batch in calls for row in batch] == ['1']


def test_invalid_existing_guide_with_complete_rows_refuses_before_any_call():
    main, names = _main(1)
    partial = _guide('1', names['1']).replace('سجل تحقق مصدر 1.4', '')
    source = main + '\n\n' + partial
    before = inspect_gap_guides(source)
    assert before.guides[0].step_count == 3
    assert not before.guides[0].valid
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(
            source, generate=lambda prompt: pytest.fail('existing action rows must be preserved'))
    assert caught.value.code == 'gap_guide_partial_source_requires_preservation'
    assert 'preserve_existing_guide_rows:1:3' in caught.value.errors
    assert caught.value.pending_ids == ('1',)
    assert caught.value.calls_used == 0


@pytest.mark.parametrize('mutation,expected', [
    (lambda text, name: text.replace('رقم 1:', 'رقم 99:'), 'unknown_guide_id'),
    (lambda text, name: text + '\n\n' + text, 'duplicate_guide_id'),
    (lambda text, name: text.replace(name, name + ' معدلة'), 'guide_name_mismatch'),
    (lambda text, name: text.replace('الإطار الزمني', 'الإطار المرتبط'), 'guide_schema_invalid'),
    (lambda text, name: text.replace('الإجراء', 'تفاصيل الإجراء'), 'guide_schema_invalid'),
    (lambda text, name: text.replace(' | المسؤول |', ' | حقل آخر |'), 'guide_schema_invalid'),
    (lambda text, name: text.replace('مالك سحابي 1', '—'), 'guide_row_invalid'),
    (lambda text, name: text.replace('الأسبوع 2', ''), 'guide_row_invalid'),
    (lambda text, name: text.replace('سجل تحقق مصدر 1.2', 'TBD'), 'guide_row_invalid'),
    (lambda text, name: '\n'.join(text.splitlines()[:-1]), 'guide_steps_insufficient'),
    (lambda text, name: text.replace('| 4 |', '| 3 |'), 'guide_step_invalid'),
    (lambda text, name: text.replace(' | سجل تحقق مصدر 1.4 |', ' |'), 'guide_row_invalid'),
    (lambda text, name: text + '\nصف أخير مبتور | مسؤول غير مكتمل', 'unexpected_response_content'),
    (lambda text, name: text.replace('#### دليل', '## دليل'), 'guide_heading_invalid'),
])
def test_bad_provider_responses_fail_closed_without_returning_a_partial_candidate(mutation, expected):
    source, names = _main(1)
    response = mutation(_guide('1', names['1']), names['1'])
    before = source
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(source, generate=lambda prompt: response)
    assert caught.value.code == 'invalid_gap_guide_response'
    assert any(error.startswith(expected) for error in caught.value.errors), caught.value.errors
    assert caught.value.calls_used == 1
    assert caught.value.pending_ids == ('1',)
    assert source == before


def test_empty_heading_is_not_coverage_and_unknown_source_identity_prevents_a_call():
    main, names = _main(1)
    empty = main + f'\n\n#### دليل تنفيذ الفجوة رقم 1: {names["1"]}\n'
    assert inspect_gap_guides(empty).missing_guide_ids == ('1',)
    unknown = main + '\n\n' + _guide('2', names['1'])
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(unknown, generate=lambda prompt: pytest.fail('invalid identity'))
    assert caught.value.code == 'invalid_gap_source'
    assert 'unknown_guide_id:2' in caught.value.errors
    assert caught.value.calls_used == 0


@pytest.mark.parametrize('body', [
    '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n|---|---|---|---|---|',
    '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |',
])
def test_table_separators_and_repeated_headers_do_not_count_as_existing_action_rows(body):
    main, names = _main(1)
    source = main + f'\n\n#### دليل تنفيذ الفجوة رقم 1: {names["1"]}\n\n' + body
    coverage = inspect_gap_guides(source)
    assert not coverage.complete
    assert coverage.missing_guide_ids == ('1',)
    assert coverage.guides[0].step_count == 0


def test_action_table_under_an_unrelated_inner_heading_cannot_prove_the_outer_gap():
    main, names = _main(1)
    guide = _guide('1', names['1']).replace('\n\n| الخطوة', '\n\n##### موضوع مختلف\n\n| الخطوة')
    coverage = inspect_gap_guides(main + '\n\n' + guide)
    assert not coverage.complete
    assert 'guide_table_heading_mismatch:1' in coverage.errors


def test_missing_requested_id_and_rewrite_of_main_rows_are_refused():
    main, names = _main(2)
    for response, expected in [
        (_guide('1', names['1']), 'missing_guide_id:2'),
        (main + '\n\n' + _guide('1', names['1']) + '\n\n' + _guide('2', names['2']),
         'unbound_response_table'),
    ]:
        with pytest.raises(GapGuideError) as caught:
            complete_missing_gap_guides(main, generate=lambda prompt: response)
        assert expected in caught.value.errors
        assert caught.value.calls_used == 1


def test_late_failed_batch_is_atomic_and_reports_all_uncommitted_ids_and_spent_calls():
    source, _ = _main(5)
    calls = []
    good = _provider(calls)

    def generate(prompt):
        if len(calls) == 1:
            calls.append(_requested(prompt))
            return ''
        return good(prompt)

    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(source, generate=generate)
    assert caught.value.code == 'gap_guide_empty_response'
    assert caught.value.calls_used == 2
    assert caught.value.pending_ids == ('1', '2', '3', '4', '5')
    assert len(calls) == 2
    assert inspect_gap_guides(source).valid_guide_ids == ()


def test_generation_exception_counts_the_attempt_and_never_retries():
    source, _ = _main(1)
    calls = []

    def unavailable(prompt):
        calls.append(prompt)
        raise RuntimeError('synthetic provider failure')

    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(source, generate=unavailable)
    assert caught.value.code == 'gap_guide_generation_failed'
    assert caught.value.calls_used == 1
    assert len(calls) == 1


def test_candidate_validator_checks_each_batch_and_the_final_source_before_return():
    source, _ = _main(5)
    checked = []
    calls = []
    result = complete_missing_gap_guides(source, generate=_provider(calls),
                                         candidate_validator=checked.append)
    assert len(checked) == 3
    assert checked[-1] == result.markdown
    assert all(not text.startswith('## 4.') for text in checked[:-1])


@pytest.mark.parametrize('validator', [lambda text: False,
                                     lambda text: (_ for _ in ()).throw(ValueError('domain leak'))])
def test_candidate_validator_refusal_cannot_be_interpreted_as_success(validator):
    source, _ = _main(1)
    calls = []
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(source, generate=_provider(calls),
                                    candidate_validator=validator)
    assert caught.value.code == 'gap_guide_candidate_rejected'
    assert caught.value.calls_used == 1


def test_domain_forbidden_terms_are_rejected_without_fallback_content():
    source, names = _main(1)
    response = _guide('1', names['1']).replace('اختبار ضابط', 'data governance')
    with pytest.raises(GapGuideError) as caught:
        complete_missing_gap_guides(
            source, generate=lambda prompt: response,
            context={'domain_context': {'forbidden_terms': ['data governance']}})
    assert caught.value.code == 'gap_guide_domain_violation'
    assert caught.value.calls_used == 1
    assert caught.value.pending_ids == ('1',)


def test_duplicate_main_ids_or_missing_main_cells_fail_without_spending_calls():
    main, names = _main(2)
    for source in (main.replace('| 2 |', '| 1 |'), main.replace('وصف مصدر مستقل NCA CCC 2', '')):
        with pytest.raises(GapGuideError) as caught:
            complete_missing_gap_guides(source, generate=lambda prompt: pytest.fail('invalid source'))
        assert caught.value.code == 'invalid_gap_source'
        assert caught.value.calls_used == 0


def test_english_guides_use_the_actual_canonical_timeframe_label():
    source, _ = _main(1, lang='en')
    calls = []
    result = complete_missing_gap_guides(source, lang='en', generate=_provider(calls, lang='en'))
    assert '| Step | Action | Owner | Timeframe | Output |' in result.markdown
    assert inspect_gap_guides(result.markdown, lang='en').complete



def test_partial_guide_completes_unterminated_source_row_without_losing_cells():
    main, names = _main(1)
    first_two = _guide('1', names['1'], steps=2)
    source = main + '\n\n' + first_two.removesuffix('|')
    assert 'guide_row_invalid:1' in inspect_gap_guides(source).errors
    calls = []
    result = complete_missing_gap_guides(
        source, generate=_provider(calls), preserve_partial_steps=True)
    assert result.coverage.complete and result.calls_used == 1
    assert result.markdown == main + '\n\n' + _guide('1', names['1'], steps=4)
