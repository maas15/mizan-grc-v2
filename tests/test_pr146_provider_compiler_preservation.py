"""Provider substance must survive canonical compilation, replay and freeze."""

from __future__ import annotations

from copy import deepcopy
import re

import pytest

from release_engine_v3.canonical_document import build_final_document_artifact
from release_engine_v3.rel32_compiler import compile_canonical_strategy_document
from tests.fixtures.pr146_provider_strategy import (
    CCC_MARKERS,
    SELECTED_FRAMEWORKS,
    provider_sections,
)


def _kpi_counter_source(*, formula_rows=2, adjacent=False, main_rows=12):
    """Existing canonical fixture plus companion formulas, never live text."""
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    from release_engine_v3.rel32_table_schema_binding import schema_header_labels
    source = provider_sections()['kpis']
    lines = source.splitlines()
    source = '\n'.join(line for line in lines if not (
        (match := re.match(r'^\|\s*(\d+)\s*\|', line))
        and int(match[1]) > main_rows))
    _, main, errors = _canonicalize_provider_tables(
        source, 'kpi_main', lang='ar', preserve_row_numbers=True)
    assert not errors and len(main) == main_rows
    formula = '\n'.join([
        '| ' + ' | '.join(schema_header_labels('kpi_formula', 'ar')) + ' |',
        '|---|---|---|---|',
        *('| ' + ' | '.join(row[key] for key in
                           ('row_num', 'indicator', 'formula', 'source')) + ' |'
          for _, row in main[:formula_rows]),
    ])
    guides = ['### أدلة تقييم مؤشرات الأداء']
    for _, row in main:
        guides.append('\n'.join([
            f'#### دليل تقييم المؤشر رقم {row["row_num"]}: {row["indicator"]}',
            '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |',
            '|---|---|---|---|---|',
            *(f'| {step} | فحص سجلات القياس للعينة {step} | {row["source"]} '
              f'| {row["owner"]} | محضر تحقق العينة {step} |' for step in range(1, 5)),
            '**الصيغة:** ' + row['formula'],
        ]))
    separator = '\n\n' if adjacent else '\n\n### صيغة الاحتساب\n\n'
    return source + separator + formula + '\n\n' + '\n\n'.join(guides), main


@pytest.mark.parametrize('formula_rows,main_rows,adjacent', [
    (2, 10, False), (2, 12, False), (12, 12, False), (2, 12, True),
])
def test_kpi_counter_excludes_canonical_formula_companion_rows(
        source_repair_application, formula_rows, main_rows, adjacent):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source, expected = _kpi_counter_source(
        formula_rows=formula_rows, main_rows=main_rows, adjacent=adjacent)
    before = source.encode()
    _, actual, errors = _canonicalize_provider_tables(
        source, 'kpi_main', lang='ar', preserve_row_numbers=True)
    assert not errors and actual == expected
    assert source_repair_application.count_substantive_kpis(source) == len(actual)
    assert source.encode() == before


def test_kpi_counter_complete_section_is_noop_with_original_guides(
        source_repair_application, monkeypatch):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    application = source_repair_application
    source, rows = _kpi_counter_source()
    assert section_meets_provider_contract('kpis', source, 'ar')
    sections = {'kpis': source}
    before = deepcopy(sections)

    def forbidden(**kwargs):
        raise AssertionError('Complete KPI main rows and guides must not request repair')

    monkeypatch.setattr(application, 'ai_repair_strategy_section', forbidden)
    result = application.synthesize_kpi_depth(
        sections, 'ar', domain='Cyber Security',
        fw_short='NCA ECC, NCA DCC, NCA CCC', generation_mode='consulting',
        request_context=_source_contract_context())
    assert result == 0 and len(rows) == 12 and sections == before
    assert len(application._PER_KPI_GUIDE_HEADING_RE.findall(source)) == 12


def test_kpi_counter_valid_single_repair_keeps_all_main_cells_and_guide_bytes(
        source_repair_application, monkeypatch):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    application = source_repair_application
    previous, original_rows = _kpi_counter_source(main_rows=9)
    candidate, candidate_rows = _kpi_counter_source()
    assert section_meets_provider_contract('kpis', candidate, 'ar')
    sections = {'kpis': previous}
    calls = []

    def repaired(**kwargs):
        calls.append(deepcopy(kwargs))
        return candidate

    monkeypatch.setattr(application, 'ai_repair_strategy_section', repaired)
    result = application.synthesize_kpi_depth(
        sections, 'ar', domain='Cyber Security',
        fw_short='NCA ECC, NCA DCC, NCA CCC', generation_mode='consulting',
        request_context=_source_contract_context())
    assert result == 12 and len(calls) == 1
    assert calls[0]['sections']['kpis'] == previous
    assert sections['kpis'].encode() == candidate.encode()
    _, actual, errors = _canonicalize_provider_tables(
        sections['kpis'], 'kpi_main', lang='ar', preserve_row_numbers=True)
    assert not errors and actual == candidate_rows
    assert [row for _, row in actual[:9]] == [row for _, row in original_rows]
    before_guides = previous.split('### أدلة تقييم مؤشرات الأداء', 1)[1].strip()
    assert before_guides in sections['kpis']


@pytest.mark.parametrize('bad', ['missing-guide', 'missing-target', 'too-few-main'])
def test_kpi_counter_true_quality_defects_still_refuse_and_preserve_entry(
        source_repair_application, monkeypatch, bad):
    application = source_repair_application
    previous, _ = _kpi_counter_source(main_rows=9)
    candidate, _ = _kpi_counter_source(main_rows=9 if bad == 'too-few-main' else 12)
    if bad == 'missing-guide':
        candidate = candidate.split('#### دليل تقييم المؤشر رقم 12:', 1)[0].rstrip()
    elif bad == 'missing-target':
        candidate = candidate.replace('| KPI | 100% |', '| KPI | — |', 1)
    sections = {'kpis': previous}
    before = deepcopy(sections)
    calls = []

    def repaired(**kwargs):
        calls.append(kwargs)
        return candidate

    monkeypatch.setattr(application, 'ai_repair_strategy_section', repaired)
    with pytest.raises(application.RepairError, match='AI-repaired KPI section invalid'):
        application.synthesize_kpi_depth(
            sections, 'ar', domain='Cyber Security',
            fw_short='NCA ECC, NCA DCC, NCA CCC', generation_mode='consulting',
            request_context=_source_contract_context())
    assert len(calls) == 1 and sections == before


@pytest.mark.parametrize('source,expected', [
    ('| # | KPI | Target | Formula |\n|---|---|---|---|\n'
     '| 1 | Service test | 90% | (A / B) * 100 |', 1),
    ('| # | وصف المؤشر | المستهدف | صيغة الاحتساب | المبرر | الإطار الزمني |\n'
     '|---|---|---|---|---|---|\n| 1 | نسبة الخدمات المختبرة | 90% | A / B | تحقق النتيجة | 12 شهر |', 1),
    ('| # | KPI | Target | Formula |\n|---|---|---|---|\n'
     '| 1 | Service test | — | (A / B) * 100 |', 0),
    ('| # | الإجراء | النظام | المسؤول | الناتج |\n|---|---|---|---|---|\n'
     '| 1 | فحص السجل | نظام القياس | مالك السجل | نتيجة الاختبار |', 0),
])
def test_kpi_counter_preserves_legacy_and_unrelated_table_behavior(
        source_repair_application, source, expected):
    assert source_repair_application.count_substantive_kpis(source) == expected


def _context(source=None):
    backend = {'selected_frameworks': list(SELECTED_FRAMEWORKS), 'domain': 'cyber'}
    if source is not None:
        backend['provider_strategy_sections'] = deepcopy(source)
    return {'domain': 'cyber', 'lang': 'ar', 'backend': backend}


def _assert_provider_programs(sections):
    for section in ('pillars', 'gaps', 'roadmap', 'kpis', 'traceability'):
        for marker in CCC_MARKERS:
            assert marker in sections[section], (section, marker)


def _pre_gate_provider_source():
    """Twelve accepted gaps distinguish source preservation from catalog floors."""
    source = provider_sections()
    extra = [
        (11, 'غياب سجل استثناءات السحابة غيم-73',
         'توثيق الاستثناءات السحابية ومدتها واعتماد مسؤول الضابط وفق NCA CCC'),
        (12, 'قصور اختبار مناطق إقامة النسخ غيم-73',
         'اختبار منع نقل النسخ السحابية خارج المنطقة المعتمدة وفق NCA DCC وNCA CCC'),
    ]
    main, guides = source['gaps'].split('#### دليل تطبيق الفجوة', 1)
    main = main.rstrip() + '\n' + '\n'.join(
        f'| {number} | {name} | {description} | عالية | مفتوحة |'
        for number, name, description in extra)
    source['gaps'] = main + '\n\n#### دليل تطبيق الفجوة' + guides
    for number, name, description in extra:
        source['gaps'] += (
            f'\n\n#### دليل تطبيق الفجوة {number}: {name}\n\n'
            '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n'
            '|---|---|---|---|---|\n'
            + '\n'.join(
                f'| {step} | اختبار {description} في العينة {step} '
                f'| مدير الضبط السحابي {number} | الشهر {step} '
                f'| محضر اختبار غيم-73 {number}.{step} |'
                for step in range(1, 5)))
    return source


def _assert_all_provider_table_rows(source, compiled):
    from release_engine_v3.rel32_compiler import (
        PROVIDER_SECTION_SCHEMAS, _canonicalize_provider_tables,
    )
    schemas = list(PROVIDER_SECTION_SCHEMAS.items()) + [
        ('gaps', 'gap_action'), ('traceability', 'trace_fw_gap')]
    for section, schema in schemas:
        _, expected, source_errors = _canonicalize_provider_tables(
            source[section], schema, lang='ar')
        _, actual, actual_errors = _canonicalize_provider_tables(
            compiled[section], schema, lang='ar')
        assert not source_errors and not actual_errors, (schema, source_errors, actual_errors)
        assert expected, schema
        assert [row for _, row in actual] == [row for _, row in expected], schema
        if schema == 'gap_action':
            # A preserved action must remain attached to its original gap.
            assert actual == expected


@pytest.mark.parametrize('selection', [
    'NCA ECC, NCA DCC, NCA CCC',
    'NCA ECC، NCA DCC، NCA CCC',
    list(SELECTED_FRAMEWORKS),
    tuple(SELECTED_FRAMEWORKS),
])
def test_save_gate_boundary_preserves_full_provider_source(selection, capsys):
    from release_engine_v3.rel32_compiler import apply_compiler_first_save_gate_sections
    import json
    source = _pre_gate_provider_source()
    before = deepcopy(source)
    original_selection = deepcopy(selection)
    compiled, repairs = apply_compiler_first_save_gate_sections(
        source, domain='cyber', lang='ar',
        flags={'rel3': True, 'rel31': True}, selected_frameworks=selection)
    assert source == before and selection == original_selection
    assert 'rel32:provider_structured_content_preserved' in repairs
    _assert_all_provider_table_rows(before, compiled)
    events = [json.loads(line.split('] ', 1)[1])
              for line in capsys.readouterr().out.splitlines()
              if line.startswith('[REL32-COMPILER] ')]
    assert events[-1]['schema']['gaps'] == 12
    assert events[-1]['provider_schema_blockers'] == []
    assert set(events[-1]['provider_preserved_sections']) == {
        'vision', 'pillars', 'gaps', 'roadmap', 'kpis', 'governance', 'traceability'}


@pytest.mark.parametrize('context', [
    {'selected_frameworks': 'NCA ECC, NCA DCC, NCA CCC'},
    {'backend': {'selected_frameworks': 'NCA ECC, NCA DCC, NCA CCC'}},
    {'backend': {'requested_frameworks': 'NCA ECC, NCA DCC, NCA CCC',
                 'selected_frameworks': ['NCA ECC']}},
])
def test_compiler_boundary_keeps_whole_framework_labels(context):
    before = deepcopy(context)
    result = compile_canonical_strategy_document(_pre_gate_provider_source(), {
        'domain': 'cyber', 'lang': 'ar', **context})
    assert context == before
    assert result.passed, result.blocking_errors
    assert result.document.metadata['selected_frameworks'] == [
        'NCA ECC', 'NCA DCC', 'NCA CCC']
    assert result.document.metadata['provider_table_authority'] is True


@pytest.mark.parametrize('requested', [[], ()])
def test_save_gate_boundary_respects_explicit_empty_requested_frameworks(requested):
    from release_engine_v3.rel32_compiler import apply_compiler_first_save_gate_sections
    _, repairs = apply_compiler_first_save_gate_sections(
        provider_sections(), domain='cyber', lang='ar',
        flags={'rel3': True, 'rel31': True},
        selected_frameworks='NCA ECC, NCA DCC, NCA CCC',
        backend={'requested_frameworks': requested})
    assert 'rel32:provider_structured_content_preserved' not in repairs


@pytest.mark.parametrize('domain,selection', [
    ('cyber', 'NCA ECC, NCA DCC'), ('data', 'NDMO, PDPL')])
def test_save_gate_boundary_retains_non_ccc_catalog_behavior(domain, selection):
    from release_engine_v3.rel32_compiler import apply_compiler_first_save_gate_sections
    kwargs = {'domain': domain, 'lang': 'ar', 'flags': {'rel3': True, 'rel31': True}}
    scalar, scalar_repairs = apply_compiler_first_save_gate_sections(
        provider_sections(), selected_frameworks=selection, **kwargs)
    listed, listed_repairs = apply_compiler_first_save_gate_sections(
        provider_sections(), selected_frameworks=selection.split(', '), **kwargs)
    assert scalar == listed
    assert scalar_repairs == listed_repairs
    assert 'rel32:provider_structured_content_preserved' not in scalar_repairs


def test_save_gate_boundary_keeps_missing_provider_guide_blocking(capsys):
    import json
    from release_engine_v3.rel32_compiler import apply_compiler_first_save_gate_sections
    source = _pre_gate_provider_source()
    source['gaps'] = source['gaps'].split('#### دليل تطبيق الفجوة 12:', 1)[0]
    compiled, repairs = apply_compiler_first_save_gate_sections(
        source, domain='cyber', lang='ar',
        flags={'rel3': True, 'rel31': True},
        selected_frameworks='NCA ECC, NCA DCC, NCA CCC')
    assert 'rel32:provider_structured_content_preserved' in repairs
    assert 'دليل تطبيق الفجوة 12:' not in compiled['gaps']
    events = [json.loads(line.split('] ', 1)[1])
              for line in capsys.readouterr().out.splitlines()
              if line.startswith('[REL32-COMPILER] ')]
    assert not events[-1]['passed']
    assert 'rel32_provider_schema:gap_guide_missing:12' in events[-1]['provider_schema_blockers']


def test_provider_tables_are_canonicalized_without_catalog_substitution():
    result = compile_canonical_strategy_document(provider_sections(), _context())
    assert result.passed, result.blocking_errors
    _assert_provider_programs(result.legacy_sections)
    assert len(result.document.strategic_objectives) == 8
    assert len(result.document.pillar_initiatives) == 12
    assert len(result.document.gap_treatments) == 30
    assert len(result.document.roadmap) == len(result.document.kpis) == 12
    assert len(result.document.governance_roles) == 7
    assert len(result.document.traceability_initiative_matrix) == 10
    assert any('Cloud IAM' in row.description for row in result.document.pillar_initiatives)
    assert any('إقامة البيانات' in row.initiative for row in result.document.roadmap)
    assert any('المسؤولية المشتركة' in row.name for row in result.document.kpis)


def test_formulas_sources_and_nondefault_targets_remain_identical_in_appendix():
    result = compile_canonical_strategy_document(provider_sections(), _context())
    assert result.passed, result.blocking_errors
    formulas = {row.number: row for row in result.document.kpi_formulas}
    for row in result.document.kpis:
        appendix = formulas[row.number]
        assert (row.name, row.formula, row.source) == (
            appendix.name, appendix.formula, appendix.source)
    assert next(r for r in result.document.kpis if 'MTTD' in r.name).target == '≤ 12 دقيقة'
    assert next(r for r in result.document.kpis if 'MTTR' in r.name).target == '≤ 3 ساعات'
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    assert check_duplicate_metric_labels(
        result.legacy_sections['kpis'], canonical_kpis=result.legacy_sections['kpis']) == []
    # The compiler must not emit the detached table body that Marked treats
    # as a pipe paragraph on History/reopen.
    assert not re.search(r'\|---\|---\|---\|---\|\n\s*\n\| 1 \|', result.legacy_sections['kpis'])


def test_unseen_provider_values_survive_recompilation_and_frozen_artifact():
    source = {key: value.replace('غيم-73', 'مدار-84').replace('≤ 12 دقيقة', '≤ 9 دقائق')
              for key, value in provider_sections().items()}
    # Simulate an intervening legacy migration which rebuilt generic catalogs.
    lossy = compile_canonical_strategy_document({}, {
        'domain': 'cyber', 'lang': 'ar', 'selected_frameworks': ['NCA ECC', 'NCA DCC'],
    }).legacy_sections
    replay = compile_canonical_strategy_document(lossy, _context(source))
    assert replay.passed, replay.blocking_errors
    for key in ('pillars', 'gaps', 'roadmap', 'kpis', 'traceability'):
        assert 'مدار-84' in replay.legacy_sections[key]
        assert 'غيم-73' not in replay.legacy_sections[key]
    artifact = build_final_document_artifact({
        'domain': 'cyber', 'language': 'ar', 'sections': lossy,
        'contract_meta': {'domain': 'cyber', 'lang': 'ar', 'document_type': 'strategy',
                          'selected_frameworks': list(SELECTED_FRAMEWORKS)},
        '_rel32_backend': _context(source)['backend'],
    }, freeze=True)
    assert artifact.frozen, artifact.blocking_errors
    assert 'مراجعة أدوار المستأجر السحابي مدار-84' in artifact.final_markdown_view
    assert 'سجل إقامة البيانات السحابية مدار-84' in artifact.final_markdown_view
    assert '≤ 9 دقائق' in artifact.final_markdown_view
    assert artifact.selected_frameworks == SELECTED_FRAMEWORKS


def test_missing_provider_roadmap_is_not_replaced_by_catalog_claims():
    source = provider_sections()
    source['roadmap'] = '## خارطة الطريق التنفيذية\n\nستتم معالجة ضوابط NCA CCC.'
    result = compile_canonical_strategy_document(source, _context())
    assert not result.passed
    assert 'rel32_provider_schema:roadmap:missing_table' in result.blocking_errors
    assert not result.document.roadmap
    assert '| المرحلة' not in result.legacy_sections['roadmap']


def test_canonical_requested_framework_snapshot_activates_provider_authority():
    result = compile_canonical_strategy_document(provider_sections(), {
        'domain': 'cyber', 'lang': 'ar', 'backend': {
            'requested_frameworks': ('nca_ecc', 'nca_dcc', 'nca_ccc'),
            'selected_frameworks': ['NCA ECC', 'NCA DCC'],
        },
    })
    assert result.passed, result.blocking_errors
    _assert_provider_programs(result.legacy_sections)
    assert result.document.metadata['selected_frameworks'] == [
        'nca_ecc', 'nca_dcc', 'nca_ccc']


def test_null_requested_snapshot_does_not_erase_existing_ccc_selection():
    context = _context()
    context['backend']['requested_frameworks'] = None
    result = compile_canonical_strategy_document(provider_sections(), context)
    assert result.passed, result.blocking_errors
    _assert_provider_programs(result.legacy_sections)


def test_incomplete_provider_row_fails_closed_instead_of_inventing_owner():
    source = provider_sections()
    source['roadmap'] = source['roadmap'].replace('| مدير الهوية السحابية |', '| — |')
    result = compile_canonical_strategy_document(source, _context())
    assert not result.passed
    assert 'rel32_provider_schema:roadmap:missing_value' in result.blocking_errors
    assert not any('مراجعة أدوار المستأجر السحابي' in row.initiative
                   for row in result.document.roadmap)


def test_freeze_keeps_invalid_source_row_blocker_even_with_complete_valid_rows():
    source = provider_sections()
    # All twelve valid programs remain, so ordinary row-count/coverage checks
    # pass. This extra malformed row must still require source repair.
    source['roadmap'] += ('\n| المرحلة الثالثة | 12–18 شهراً | اختبار إضافي للأدوار السحابية '
                          '| — | تقرير صلاحيات سحابية مستقل | NCA CCC |\n')
    artifact = build_final_document_artifact({
        'domain': 'cyber', 'language': 'ar', 'sections': source,
        'contract_meta': {'domain': 'cyber', 'lang': 'ar', 'document_type': 'strategy',
                          'selected_frameworks': list(SELECTED_FRAMEWORKS)},
        '_rel32_backend': _context(source)['backend'],
    }, freeze=True)
    assert not artifact.frozen
    assert 'rel32_provider_schema:roadmap:missing_value' in artifact.blocking_errors
    assert 'مراجعة أدوار المستأجر السحابي غيم-73' in artifact.final_markdown_view


def test_each_provider_gap_requires_its_own_action_guide():
    source = provider_sections()
    source['gaps'] = source['gaps'].split('#### دليل تطبيق الفجوة 6:', 1)[0]
    result = compile_canonical_strategy_document(source, _context())
    assert not result.passed
    missing = [error for error in result.blocking_errors if 'gap_guide_missing:' in error]
    assert len(missing) == 5
    assert len(result.document.gap_treatments) == 15


def test_provider_snapshot_never_crosses_domain_boundary():
    result = compile_canonical_strategy_document({}, {
        'domain': 'data', 'lang': 'ar', 'backend': _context(provider_sections())['backend'],
    })
    assert 'غيم-73' not in '\n'.join(result.legacy_sections.values())
    assert not result.document.metadata.get('provider_preserved_sections')


def test_provider_traceability_requires_gap_mapping_as_well_as_initiatives():
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    source = provider_sections()
    lines = source['traceability'].splitlines()
    shortened = []
    for line in lines:
        if line.startswith('|'):
            cells = [cell.strip() for cell in line.strip('|').split('|')]
            line = '| ' + ' | '.join(cells[i] for i in (0, 3, 4, 5)) + ' |'
        shortened.append(line)
    source['traceability'] = '\n'.join(shortened)
    defects = validate_provider_strategy_sections(source)
    assert defects['traceability'] == ['rel32_provider_schema:traceability:missing_gap_matrix']


def test_cloud_copy_classification_is_not_a_duplicate_backup_metric():
    from release_engine.kpi_model import resolve_kpi_canonical_family
    assert resolve_kpi_canonical_family(
        'نسبة تصنيف النسخ وإقامة البيانات السحابية داخل المنطقة المعتمدة') == 'data_classification'
    assert resolve_kpi_canonical_family('نسبة النسخ المقيمة في المنطقة السحابية المعتمدة') is None
    assert resolve_kpi_canonical_family('نسبة نجاح استعادة النسخ Backup DR') == 'backup_dr'
    assert resolve_kpi_canonical_family('Backup recovery success') == 'backup_dr'
    assert resolve_kpi_canonical_family('Backup restore test success') == 'backup_dr'
    assert resolve_kpi_canonical_family('Disaster recovery DR exercise') == 'backup_dr'


def test_genuine_duplicate_backup_indicators_still_block_export_evidence():
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    source = provider_sections()['kpis']
    source += ('\n| 13 | نسبة نجاح النسخ الاحتياطي للأنظمة | KPI | 100% '
               '| عدد النسخ الناجحة / إجمالي النسخ × 100 | منصة النسخ '
               '| شهري | مدير استمرارية الأعمال |\n')
    assert 'duplicate_backup_dr' in check_duplicate_metric_labels(source, canonical_kpis=source)


@pytest.mark.parametrize('route', ['preview', 'docx', 'pdf'])
@pytest.mark.parametrize('blocked_in_bound_request', [False, True])
@pytest.mark.parametrize('blocker', [
    'final_quality_gate_failed:selected_framework_coverage_missing:CCC:cloud_iam:final_artifact',
    'rel32_provider_schema:roadmap:missing_value',
    'final_quality_gate_failed:provider_source_repair_failed:governance:source_rows_removed',
    'final_quality_gate_failed:sealed_artifact_hash_mismatch',
])
def test_final_source_blockers_precede_frozen_and_cached_export(
        route, blocked_in_bound_request, blocker):
    from release_engine_v3.orchestrator import (
        rel3_build_render_tree, rel3_export_with_evidence,
    )
    source = provider_sections()
    artifact = build_final_document_artifact({
        'artifact_id': 'pr146-provider-blocker', 'strategy_id': 'pr146-provider-blocker',
        'domain': 'cyber', 'language': 'ar', 'sections': source,
        'contract_meta': {'domain': 'cyber', 'lang': 'ar',
                          'selected_frameworks': list(SELECTED_FRAMEWORKS)},
        '_rel32_backend': _context(source)['backend'],
    }, freeze=True)
    assert artifact.frozen, artifact.blocking_errors
    # Prime the real render cache before the final validation result arrives.
    assert rel3_build_render_tree(artifact).render_tree_hash
    backend = {}
    if blocked_in_bound_request:
        backend['_rel32_export_artifact_dict'] = {
            'artifact_id': artifact.artifact_id, 'strategy_id': artifact.strategy_id,
            'blocking_errors': [blocker],
        }
        assert artifact.blocking_errors == []  # old cached model
    else:
        artifact.blocking_errors.append(blocker)
        artifact.release_ready_final_passed = False
    exported, evidence = rel3_export_with_evidence(route, artifact, backend=backend)
    assert not evidence.export_return_allowed
    assert blocker in evidence.blocking_errors
    assert blocker in exported.blocking_errors
    assert not (exported.docx_bytes or exported.pdf_bytes or exported.preview_html)


@pytest.mark.parametrize('inconsistent_period', [False, True])
def test_professional_quality_gate_preserves_provider_rows_and_checks_their_periods(
        inconsistent_period):
    from professional_strategy_render import (
        enrich_professional_blocks, frozen_provider_fidelity_rendering,
        pop_frozen_provider_rendering, prepare_pdf_render_model,
        prcy47_docmodel_professional_checks, push_frozen_provider_rendering,
    )
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source = provider_sections()
    if inconsistent_period:
        # A phase/period contradiction must fail validation, not be hidden by
        # rewriting the source phase into a catalog's 24-month schedule.
        source['roadmap'] = source['roadmap'].replace('12–18 شهراً', '0–6 أشهر')
    _, parsed, errors = _canonicalize_provider_tables(source['roadmap'], 'roadmap', lang='ar')
    assert not errors
    keys = ('phase', 'period', 'initiative', 'owner', 'deliverable', 'framework')
    expected = [[row[key] for key in keys] for _, row in parsed]
    token = push_frozen_provider_rendering(source)
    try:
        model = enrich_professional_blocks({
            'domain': 'cyber', 'lang': 'ar', 'blocks': {},
            'selected_frameworks': list(SELECTED_FRAMEWORKS),
        }, source, {'domain': 'cyber'}, 'ar')
        prepare_pdf_render_model(model, 'ar')
        checks = prcy47_docmodel_professional_checks(model, 'ar')
        assert model['blocks']['roadmap']['tables'][0]['rows'] == expected
        assert checks['roadmap_phase_coverage_valid'] is (not inconsistent_period)
    finally:
        pop_frozen_provider_rendering(token)
    assert not frozen_provider_fidelity_rendering()


def test_provider_export_context_resets_after_writer_exception(monkeypatch):
    import release_engine_v3.orchestrator as orchestrator
    from professional_strategy_render import frozen_provider_fidelity_rendering
    source = provider_sections()
    artifact = build_final_document_artifact({
        'domain': 'cyber', 'language': 'ar', 'sections': source,
        'contract_meta': {'domain': 'cyber', 'lang': 'ar', 'document_type': 'strategy',
                          'selected_frameworks': list(SELECTED_FRAMEWORKS)},
        '_rel32_backend': _context(source)['backend'],
    }, freeze=True)
    assert artifact.frozen

    def failing_writer(*args, **kwargs):
        assert frozen_provider_fidelity_rendering()
        raise RuntimeError('synthetic writer failure')

    monkeypatch.setattr(orchestrator, 'rel3_export', failing_writer)
    with pytest.raises(RuntimeError, match='synthetic writer failure'):
        orchestrator.rel3_export_with_evidence('pdf', artifact, backend={})
    assert not frozen_provider_fidelity_rendering()


@pytest.fixture(scope='module')
def source_repair_application(tmp_path_factory):
    """Import the real application without configured provider credentials."""
    import importlib
    with pytest.MonkeyPatch.context() as patch:
        database = tmp_path_factory.mktemp('source-repair-app') / 'app.db'
        patch.setenv('PYTHON_DOTENV_DISABLED', '1')
        patch.setenv('DATABASE_URL', 'sqlite:///' + str(database))
        patch.setenv('DATABASE_PATH', str(database))
        patch.setenv('ADMIN_PASSWORD', 'test-admin-password')
        patch.setenv('SECRET_KEY', 'test-source-repair-key')
        for key in ('OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GOOGLE_API_KEY',
                    'GEMINI_API_KEY', 'GROQ_API_KEY', 'DEEPSEEK_API_KEY'):
            patch.setenv(key, '')
        yield importlib.import_module('app')


def _source_contract_context():
    return {'domain': 'Cyber Security', 'generation_mode': 'consulting',
            'document_type': 'strategy', 'doc_subtype': 'technical',
            'requested_frameworks': list(SELECTED_FRAMEWORKS),
            'frameworks': list(SELECTED_FRAMEWORKS),
            'org_name': 'جهة غيم-73', 'sector': 'Government', 'maturity': 'developing'}


@pytest.mark.parametrize('maturity_fields,expected', [
    ({'maturity_level': 'developing'}, 'developing'),
    ({'maturity_level': 'developing', 'maturity': 'initial'}, 'developing'),
    ({'maturity': 'initial'}, 'initial'),
])
def test_late_section_repair_uses_submitted_maturity(
        source_repair_application, monkeypatch, maturity_fields, expected):
    app = source_repair_application
    sections = provider_sections()
    keys = ('governance', 'traceability')
    originals = {key: sections.pop(key) for key in keys}
    context = _source_contract_context()
    context.pop('maturity')
    context.update(maturity_fields)
    observed = {}

    def repair(section_key, maturity, **kwargs):
        observed[section_key] = maturity
        return originals[section_key]

    monkeypatch.setattr(app, 'ai_repair_strategy_section', repair)
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', context)
    assert set(proof['repaired_sections']) == set(keys)
    assert observed == dict.fromkeys(keys, expected)


def _source_data_lines(text):
    lines = text.splitlines()
    result = []
    in_table = False
    for index, line in enumerate(lines):
        if not line.strip().startswith('|'):
            in_table = False
            continue
        if re.fullmatch(r'[| :\-]+', line.strip()):
            in_table = True
        elif in_table:
            result.append(index)
    return result


def _source_repair_case(key, *, legacy_shape=False):
    """Retain provider cells while reproducing the live pre-repair defects."""
    expected = provider_sections()
    source = deepcopy(expected)
    lines = source[key].splitlines()
    indices = _source_data_lines(source[key])
    floor = {'vision': 8, 'pillars': 12, 'roadmap': 12, 'kpis': 10}[key]
    if legacy_shape and key in ('pillars', 'roadmap'):
        for number, index in enumerate(indices, 1):
            cells = [x.strip() for x in lines[index].strip('|').split('|')]
            cells = ([str(number), *cells[:3]] if key == 'pillars'
                     else [str(number), cells[2], cells[3], cells[1], cells[4]])
            lines[index] = '| ' + ' | '.join(cells) + ' |'
        for index, line in enumerate(lines):
            if index + 1 < len(lines) and line.startswith('|') and re.fullmatch(r'[| :\-]+', lines[index + 1].strip()):
                headers = (['#', 'المبادرة', 'الوصف', 'المخرج المتوقع'] if key == 'pillars'
                           else ['#', 'النشاط', 'المسؤول', 'الإطار الزمني', 'المخرج'])
                lines[index] = '| ' + ' | '.join(headers) + ' |'
                lines[index + 1] = '|' + '|'.join('---' for _ in headers) + '|'
    else:
        removed = set(indices[floor - 1:])
        lines = [line for index, line in enumerate(lines) if index not in removed]
    if key == 'vision':
        # The live trace suffix made a sanitized, visibly identical response
        # fail row preservation. Keep the suffix shape from that incident.
        for number, index in enumerate(_source_data_lines('\n'.join(lines)), 1):
            lines[index] = lines[index].rstrip().rstrip('|').rstrip() + (
                f' <!-- trace:section=vision;src=bank_fallback;key=row_{number};link=gap_ref=1 --> |')
    source[key] = '\n'.join(lines)
    return source, expected[key]


@pytest.mark.parametrize('key,header', [
    ('vision', '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |'),
    ('pillars', '| المبادرة | الوصف | المخرج المتوقع | المسؤول |'),
    ('roadmap', '| المرحلة | الفترة | المبادرة | المسؤول | المخرج المتوقع | الإطار المرتبط |'),
    ('kpis', '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |'),
])
def test_ccc_source_repair_has_one_canonical_table_contract(
        key, header, source_repair_application, monkeypatch):
    app = source_repair_application
    source, response = _source_repair_case(key, legacy_shape=True)
    before = deepcopy(source)
    prompts = []
    def provider(prompt, **kwargs):
        prompts.append(prompt)
        return response
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    proof = app._pr146_repair_provider_source_sections(source, 'ar', _source_contract_context())
    assert len(prompts) == 1  # the existing per-section call budget
    assert before[key] in prompts[0]
    instructions = prompts[0].split('<existing_section>', 1)[0]
    main_headers = [line.strip() for line in instructions.splitlines()
                    if line.strip().startswith('|') and not re.fullmatch(r'[| :\-]+', line.strip())]
    assert header in main_headers
    forbidden = {
        'vision': '| # | الهدف | المقياس المستهدف | المبرر | الإطار الزمني |',
        'pillars': '| # | المبادرة | الوصف | المخرج المتوقع |',
        'roadmap': '| # | النشاط | المسؤول | الإطار الزمني | المخرج |',
        'kpis': '| # | المؤشر | النوع KPI/KRI | القيمة المستهدفة | صيغة الاحتساب | مصدر البيانات | المالك | التكرار | الإطار الزمني |',
    }
    assert forbidden[key] not in main_headers
    if key == 'pillars':
        assert '12 ركائز' not in instructions
        assert '12' in instructions and ('صفوف المبادرات' in instructions or 'صفوف مبادرات' in instructions or 'صف مبادرة' in instructions)
    assert proof['attempted_sections'] == proof['repaired_sections'] == [key]
    assert proof['blocking_errors'] == []
    assert source[key] == app._ai_repair_strip_html_and_trace(response)
    assert {k: v for k, v in source.items() if k != key} == {k: v for k, v in before.items() if k != key}


def test_trace_only_sanitization_preserves_visible_provider_cells(source_repair_application):
    app = source_repair_application
    source, _ = _source_repair_case('vision')
    original = source['vision']
    sanitized = app._ai_repair_strip_html_and_trace(original)
    assert '<!-- trace:' in original and '<!-- trace:' not in sanitized
    assert app._pr146_provider_rows_preserved(original, original, 'vision', 'ar')
    assert app._pr146_provider_rows_preserved(original, sanitized, 'vision', 'ar')
    assert source['vision'] == original  # comparison never rewrites source


@pytest.mark.parametrize('key', ['vision', 'pillars', 'roadmap', 'kpis'])
@pytest.mark.parametrize('mutation', ['visible_edit', 'row_removal'])
def test_source_repair_rejects_changed_or_removed_provider_cells(
        key, mutation, source_repair_application, monkeypatch):
    app = source_repair_application
    source, response = _source_repair_case(key)
    before = deepcopy(source)
    lines = response.splitlines()
    first = _source_data_lines(response)[0]
    cells = [x.strip() for x in lines[first].strip('|').split('|')]
    field = {'vision': 1, 'pillars': 0, 'roadmap': 2, 'kpis': 1}[key]
    cells[field] += ' تغيير جوهري'
    changed = '| ' + ' | '.join(cells) + ' |'
    if mutation == 'visible_edit':
        lines[first] = changed
    else:
        del lines[first]
        lines.append(changed)  # count stays valid while the original row is lost
    candidate = '\n'.join(lines)
    calls = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kwargs: calls.append(prompt) or candidate)
    proof = app._pr146_repair_provider_source_sections(source, 'ar', _source_contract_context())
    assert len(calls) == 1
    assert source == before
    assert proof['repaired_sections'] == []
    assert f'final_quality_gate_failed:provider_source_repair_failed:{key}:source_rows_removed' in proof['blocking_errors']


def test_source_repair_still_refuses_framework_coverage_regression(
        source_repair_application, monkeypatch):
    app = source_repair_application
    source, response = _source_repair_case('roadmap')
    before = deepcopy(source)
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs: response)
    # Exercise the helper's independent, authoritative coverage refusal even
    # when the candidate's bound table rows all pass source preservation.
    def coverage(sections, *args, **kwargs):
        return [('CCC', 'cloud_iam', 'roadmap')] if sections['roadmap'] == response else []
    monkeypatch.setattr(app, '_compute_missing_selected_framework_coverage', coverage)
    proof = app._pr146_repair_provider_source_sections(source, 'ar', _source_contract_context())
    assert source == before and proof['repaired_sections'] == []
    assert 'final_quality_gate_failed:provider_source_repair_failed:roadmap:schema_or_coverage_incomplete' in proof['blocking_errors']


def test_non_trace_cell_comments_are_not_discarded_by_preservation(source_repair_application):
    app = source_repair_application
    source = provider_sections()['vision']
    source = source.replace('6 أشهر', '6 أشهر <!-- accepted customer note -->', 1)
    candidate = app._ai_repair_strip_html_and_trace(source)
    assert not app._pr146_provider_rows_preserved(source, candidate, 'vision', 'ar')


def _canonical_pillar_body():
    return provider_sections()['pillars'].split('### ', 2)[1].split('\n', 1)[1]


@pytest.mark.parametrize('defect,expected', [
    ('none', 3), ('one_empty_owner', 2), ('all_empty_owners', 0),
    ('empty_table', 0), ('wrong_cell_count', 0),
])
@pytest.mark.parametrize('indent', ['', '  '], ids=['plain', 'indented'])
def test_canonical_pillar_counter_ignores_unrelated_action_tables(
        source_repair_application, defect, expected, indent):
    app = source_repair_application
    body = _canonical_pillar_body()
    lines = body.splitlines()
    rows = _source_data_lines(body)
    if defect == 'empty_table':
        lines = [line for i, line in enumerate(lines) if i not in rows]
    elif defect in ('one_empty_owner', 'all_empty_owners'):
        for index in rows[:1] if defect == 'one_empty_owner' else rows:
            cells = [cell.strip() for cell in lines[index].strip('|').split('|')]
            cells[-1] = ''
            lines[index] = '| ' + ' | '.join(cells) + ' |'
    elif defect == 'wrong_cell_count':
        for index in rows:
            lines[index] += ' خلية إضافية |'
    body = '\n'.join(lines)
    body = '\n'.join(indent + line if line.startswith('|') else line
                     for line in body.splitlines())
    guide = ('\n\n#### دليل تنفيذ الفجوة رقم 1: فحص الضبط\n\n'
             '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n'
             '|---|---|---|---|---|\n'
             '| 1 | تحقق من الضبط | مالك الضبط | شهر | سجل تحقق |\n'
             '| 2 | اعتمد النتيجة | مدير الضبط | شهران | اعتماد موثق |')
    original = body + guide + guide
    assert app._count_pillar_initiative_rows(original) == expected
    assert original == body + guide + guide


def test_canonical_pillar_count_reaches_real_final_richness_gate(source_repair_application):
    app = source_repair_application
    sections = provider_sections()
    before = deepcopy(sections)
    defects = app.validate_arabic_strategy_semantic_richness(
        sections, 'ar', doc_subtype='technical', generation_mode='consulting', domain='cyber')
    assert 'pillar_initiatives_insufficient' not in {tag for tag, _ in defects}
    assert sections == before
    # Removing a real row still makes the affected pillar fail the same gate.
    lines = sections['pillars'].splitlines()
    del lines[_source_data_lines(sections['pillars'])[0]]
    sections['pillars'] = '\n'.join(lines)
    defects = app.validate_arabic_strategy_semantic_richness(
        sections, 'ar', doc_subtype='technical', generation_mode='consulting', domain='cyber')
    assert 'pillar_initiatives_insufficient' in {tag for tag, _ in defects}


def test_pillar_counter_retains_legacy_numbered_rows(source_repair_application):
    body = ('| # | المبادرة | الوصف | المخرج المتوقع |\n|---|---|---|---|\n'
            + '\n'.join(f'| {i} | مبادرة {i} | إجراء مفصل للضبط {i} | سجل تحقق {i} |'
                        for i in range(1, 4)))
    assert source_repair_application._count_pillar_initiative_rows(body) == 3


@pytest.mark.parametrize('requested', [[], ()])
def test_source_repair_respects_explicit_empty_framework_snapshot(
        source_repair_application, monkeypatch, requested):
    app = source_repair_application
    source, _ = _source_repair_case('vision')
    before = deepcopy(source)
    context = _source_contract_context()
    context['requested_frameworks'] = requested
    def no_provider(*args, **kwargs):
        pytest.fail('An empty authoritative selection must not dispatch CCC source repair')
    monkeypatch.setattr(app, 'generate_ai_content', no_provider)
    proof = app._pr146_repair_provider_source_sections(source, 'ar', context)
    assert proof == {'attempted_sections': [], 'repaired_sections': [], 'blocking_errors': []}
    assert source == before


def test_source_trace_reference_uses_accepted_gaps_not_supplied_authority(source_repair_application):
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, validate_source_reference
    app = source_repair_application
    sections = provider_sections()
    context = _source_contract_context()
    context[REFERENCE_KEY] = {'accepted_rows': [{'id': '1', 'name': 'اسم مفروض'}]}
    before = deepcopy((sections, context))
    reference = app._pr146_provider_traceability_reference(sections, 'ar', context)
    assert validate_source_reference(reference, sections) == []
    assert reference != context[REFERENCE_KEY]
    assert [row['id'] for row in reference['accepted_rows']] == [str(i) for i in range(1, 11)]
    assert all(row['name'] in sections['gaps'] for row in reference['accepted_rows'])
    assert (sections, context) == before


def test_source_trace_reference_requires_valid_accepted_gap_guides(source_repair_application):
    from release_engine_v3.pr146_source_traceability import SourceTraceabilityError
    sections = provider_sections()
    sections['gaps'] = sections['gaps'].split('#### دليل تطبيق الفجوة 10:', 1)[0]
    before = deepcopy(sections)
    with pytest.raises(SourceTraceabilityError, match='accepted_gap_source_invalid'):
        source_repair_application._pr146_provider_traceability_reference(
            sections, 'ar', _source_contract_context())
    assert sections == before


def test_source_repair_rejects_semantically_invalid_trace_candidate(
        source_repair_application, monkeypatch):
    app = source_repair_application
    sections = provider_sections()
    original_trace = sections['traceability']
    sections['traceability'] = '## مصفوفة تتبع الأطر المرجعية\n'
    before = deepcopy(sections)
    candidate = original_trace.replace('ضعف تصنيف وجرد البيانات الحساسة', 'فجوة غير موجودة في المصدر', 1)
    prompts = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: prompts.append(prompt) or candidate)
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', _source_contract_context())
    assert len(prompts) == 1 and proof['attempted_sections'] == ['traceability']
    assert before['gaps'] in prompts[0]  # actual complete accepted source is sent
    assert proof['repaired_sections'] == [] and sections == before
    assert any('provider_source_traceability:gap_identity_mismatch' in error
               for error in proof['blocking_errors'])
    assert 'exact original name' in prompts[0]


def test_semantically_invalid_trace_is_not_a_schema_noop(source_repair_application, monkeypatch):
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    app = source_repair_application
    sections = provider_sections()
    sections['traceability'] = sections['traceability'].replace(
        'ضعف تصنيف وجرد البيانات الحساسة', 'فجوة غير موجودة في المصدر', 1)
    assert 'traceability' not in validate_provider_strategy_sections(sections, lang='ar')
    before = deepcopy(sections)
    calls = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: calls.append(prompt) or before['traceability'])
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', _source_contract_context())
    assert len(calls) == 1 and proof['attempted_sections'] == ['traceability']
    assert not proof['repaired_sections'] and proof['blocking_errors']
    assert sections == before


def test_source_repair_corrects_only_the_independently_invalid_trace_link(
        source_repair_application, monkeypatch):
    app = source_repair_application
    sections = provider_sections()
    candidate = sections['traceability']
    sections['traceability'] = candidate.replace(
        'ضعف تصنيف وجرد البيانات الحساسة', 'فجوة غير موجودة في المصدر', 1)
    before = deepcopy(sections)
    # The general guard remains strict; only the independently validated
    # source-repair slot can correct this previously invalid link.
    assert not app._pr146_provider_rows_preserved(before['traceability'], candidate, 'traceability', 'ar')
    calls = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: calls.append(prompt) or candidate)
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', _source_contract_context())
    assert len(calls) == 1
    assert proof == {'attempted_sections': ['traceability'], 'repaired_sections': ['traceability'],
                     'blocking_errors': []}
    assert sections['traceability'] == app._ai_repair_strip_html_and_trace(candidate)
    assert {k: v for k, v in sections.items() if k != 'traceability'} == {
        k: v for k, v in before.items() if k != 'traceability'}


@pytest.mark.parametrize('mutation', ['valid_link', 'initiative', 'metric', 'risk', 'primary_row_removed'])
def test_trace_link_correction_keeps_every_valid_link_and_primary_value(
        source_repair_application, monkeypatch, mutation):
    from release_engine_v3.pr146_source_traceability import validate_source_traceability
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    app = source_repair_application
    sections = provider_sections()
    candidate = sections['traceability']
    sections['traceability'] = candidate.replace(
        'ضعف تصنيف وجرد البيانات الحساسة', 'فجوة غير موجودة في المصدر', 1)
    before = deepcopy(sections)
    lines = candidate.splitlines()
    second = _source_data_lines(candidate)[1]
    cells = [cell.strip() for cell in lines[second].strip('|').split('|')]
    if mutation == 'primary_row_removed':
        del lines[second]
        lines.extend(['', '| الإطار المرجعي | مجال القدرة | الفجوة |', '|---|---|---|',
                      '| ' + ' | '.join(cells[:3]) + ' |'])
    else:
        index = {'valid_link': 1, 'initiative': 3, 'metric': 4, 'risk': 5}[mutation]
        cells[index] = 'التشفير' if mutation == 'valid_link' else cells[index] + ' تعديل جوهري'
        lines[second] = '| ' + ' | '.join(cells) + ' |'
    candidate = '\n'.join(lines)
    reference = app._pr146_provider_traceability_reference(sections, 'ar', _source_contract_context())
    assert validate_source_traceability(reference, candidate) == []
    assert 'traceability' not in validate_provider_strategy_sections({**sections, 'traceability': candidate}, lang='ar')
    calls = []
    monkeypatch.setattr(app, 'generate_ai_content', lambda prompt, **kw: calls.append(prompt) or candidate)
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', _source_contract_context())
    assert len(calls) == 1 and proof['repaired_sections'] == []
    assert 'final_quality_gate_failed:provider_source_repair_failed:traceability:source_rows_removed' in proof['blocking_errors']
    assert sections == before


def test_source_trace_uses_exact_provider_gap_names_without_catalog_renaming(
        source_repair_application, monkeypatch):
    app = source_repair_application
    sections = provider_sections()
    old = 'غياب وظيفة CISO وهيكل حوكمة الأمن السيبراني'
    name = 'غياب سياسة الأمن السيبراني الموحّدة'
    for key in ('gaps', 'traceability'):
        sections[key] = sections[key].replace(old, name)
    before = deepcopy(sections)
    def no_provider(*args, **kwargs):
        pytest.fail('A valid accepted provider gap must not be rewritten to a catalog name')
    monkeypatch.setattr(app, 'generate_ai_content', no_provider)
    proof = app._pr146_repair_provider_source_sections(sections, 'ar', _source_contract_context())
    assert proof == {'attempted_sections': [], 'repaired_sections': [], 'blocking_errors': []}
    assert sections == before


def test_source_row_guard_preserves_separate_trace_gap_cells(source_repair_application):
    app = source_repair_application
    trace = provider_sections()['traceability']
    def columns(indices):
        return '\n'.join('| ' + ' | '.join(
            [cell.strip() for cell in line.strip('|').split('|')][i] for i in indices) + ' |'
            for line in trace.splitlines() if line.startswith('|'))
    original = columns((0, 3, 4, 5)) + '\n\n' + columns((0, 1, 2))
    candidate = original.replace('ضعف تصنيف وجرد البيانات الحساسة', 'تغيير ربط الفجوة', 1)
    assert app._pr146_provider_rows_preserved(original, original, 'traceability', 'ar')
    assert not app._pr146_provider_rows_preserved(original, candidate, 'traceability', 'ar')


def test_final_artifact_sends_fresh_source_authority_to_real_compiler_boundary(
        source_repair_application, monkeypatch):
    import release_engine_v3.rel32_complete_strategy_compiler as complete
    from release_engine_v3.pr146_source_traceability import REFERENCE_KEY, validate_source_reference
    app = source_repair_application
    sections = provider_sections()
    context = _source_contract_context()
    forged = {'accepted_rows': [{'id': '1', 'name': 'اسم مفروض من الطلب'}]}
    context[REFERENCE_KEY] = forged
    before = deepcopy((sections, context))
    captured = []
    class ReachedCompiler(BaseException):
        pass
    def capture(source, *, request_context):
        captured.append(deepcopy((source, request_context)))
        raise ReachedCompiler()
    monkeypatch.setattr(complete, 'compile_complete_cyber_ar_technical_strategy', capture)
    monkeypatch.setattr(app, '_convergence_cyber_framework_coverage_repair', lambda *a, **k: 0)
    monkeypatch.setattr(app, '_rel2_pipeline_cache_begin', lambda *a: (None, None))
    monkeypatch.setattr(app, '_prcy37_emit_runtime_build_fingerprint', lambda *a, **k: None)
    monkeypatch.setattr(app, '_PRCY28_VERSION_FLAGS', {'rel3': True, 'rel31': True})
    with pytest.raises(ReachedCompiler):
        app._build_cyber_final_strategy_artifact(
            '', sections=sections, metadata=context, selected_frameworks=SELECTED_FRAMEWORKS,
            lang='ar', domain='cyber', generation_mode='consulting', doc_subtype='technical',
            request_context={'payload': context}, output_type='generation')
    assert len(captured) == 1
    source, compiler_context = captured[0]
    reference = compiler_context['backend'][REFERENCE_KEY]
    assert reference != forged and validate_source_reference(reference, source) == []
    assert compiler_context['backend']['provider_strategy_sections'] == before[0]
    assert (sections, context) == before


@pytest.mark.parametrize('case', ['valid', 'lost_reference', 'invalid_reference', 'verification_exception'])
def test_completed_status_keeps_owned_frozen_source_authority(
        source_repair_application, monkeypatch, tmp_path, case):
    from contextlib import closing
    import json
    import release_engine_v3.orchestrator as orchestrator
    from release_engine_v3.pr146_source_traceability import (
        REFERENCE_KEY, source_traceability_from_artifact,
    )
    from release_engine_v3.rel32_frozen_artifact_persist import (
        embed_rel32_frozen_artifact, extract_persisted_frozen_blob, frozen_artifact_complete,
    )
    from release_engine_v3.render_tree import build_render_tree
    app = source_repair_application
    sections = provider_sections()
    for key in ('gaps', 'traceability'):
        sections[key] = sections[key].replace(
            'غياب وظيفة CISO وهيكل حوكمة الأمن السيبراني',
            'غياب سياسة الأمن السيبراني الموحّدة')
    context = _source_contract_context()
    reference = app._pr146_provider_traceability_reference(sections, 'ar', context)
    backend = {**_context(sections)['backend'], REFERENCE_KEY: reference,
               'requested_frameworks': list(SELECTED_FRAMEWORKS)}
    artifact = build_final_document_artifact({
        'domain': 'cyber', 'language': 'ar', 'sections': sections,
        'contract_meta': {**context, 'domain': 'cyber', 'lang': 'ar',
                          'selected_frameworks': list(SELECTED_FRAMEWORKS), REFERENCE_KEY: reference},
        '_rel32_backend': backend,
    }, freeze=True, strategy_id='146')
    assert artifact.frozen and not artifact.blocking_errors, artifact.blocking_errors
    assert source_traceability_from_artifact(artifact)['stage'] == 'bound'
    build_render_tree(artifact)
    content = artifact.final_markdown_view
    meta = {**context, 'domain': 'cyber', 'lang': 'ar', 'sealed': True,
            'selected_frameworks': list(SELECTED_FRAMEWORKS),
            'quality_gate_passed': True, 'saved_content_hash': app._prcy25_compute_content_hash(content),
            'final_hash': artifact.canonical_hash, 'rel3_canonical_hash': artifact.canonical_hash,
            'rel3_render_tree_hash': artifact.render_tree_hash, REFERENCE_KEY: reference}
    saved = embed_rel32_frozen_artifact({'_contract_meta': meta}, {'rel3_artifact': artifact.to_dict()})
    assert frozen_artifact_complete(extract_persisted_frozen_blob(saved))
    frozen = extract_persisted_frozen_blob(saved)['artifact']
    if case == 'lost_reference':
        frozen['quality_results'].pop(REFERENCE_KEY)
    elif case == 'invalid_reference':
        frozen['quality_results'][REFERENCE_KEY]['reference_sha256'] = 'invalid'
    monkeypatch.setattr(app.config, 'DB_PATH', str(tmp_path / 'preview.db'))
    app.init_db()
    owner = 1467
    with closing(app.get_db_direct()) as conn, conn:
        conn.execute('INSERT INTO users(id, username, password_hash) VALUES (?, ?, ?)',
                     (owner, 'source-preview-test', 'not-a-login-fixture'))
        conn.execute('''INSERT INTO strategies
            (id,user_id,domain,language,org_name,sector,document_title,content,sections_json,
             content_json,generation_mode,artifact_status,publishability_score)
            VALUES (146,?,?,?,?,?,?,?,?,?,?,?,?)''',
            (owner, 'Cyber Security', 'ar', 'جهة اختبار مصدر التتبع', 'Government',
             'استراتيجية المصدر المحفوظ', content,
             json.dumps(artifact.legacy_sections, ensure_ascii=False),
             json.dumps(saved, ensure_ascii=False), 'consulting', 'publishable', 90))
        row_before = tuple(conn.execute(
            'SELECT content,sections_json,content_json FROM strategies WHERE id=146').fetchone())
    task = 'source-preview-' + case
    app.create_background_task(task, owner, 'Cyber Security')
    app.complete_background_task(task, json.dumps({
        'success': True, 'strategy_id': 146, 'frameworks': list(SELECTED_FRAMEWORKS),
        'requested_frameworks': list(SELECTED_FRAMEWORKS)}))
    def no_provider(*args, **kwargs):
        pytest.fail('Reopening a saved source artifact must not dispatch a provider')
    monkeypatch.setattr(app, 'generate_ai_content', no_provider)
    seen = []
    real_preview = app._rel3_gate_preview
    def preview(source, **kwargs):
        seen.append(deepcopy(kwargs.get('artifact')))
        return real_preview(source, **kwargs)
    monkeypatch.setattr(app, '_rel3_gate_preview', preview)
    if case == 'verification_exception':
        def verification_failure(*args, **kwargs):
            raise ValueError('synthetic saved-source verification failure')
        monkeypatch.setattr(orchestrator, 'rel3_export_with_evidence', verification_failure)
    client = app.app.test_client()
    with client.session_transaction() as session:
        session.update(user_id=owner, username='source-preview-test', role='user')
    response = client.get('/api/strategy-status/' + task)
    result = response.get_json()
    assert response.status_code == 200
    if case == 'valid':
        assert result['status'] == 'done', result
        assert seen and seen[-1] is not None
        observed = source_traceability_from_artifact(seen[-1]['rel3_artifact'])
        assert observed['stage'] == 'bound'
        assert observed['accepted_rows'] == reference['accepted_rows']
        assert 'غياب سياسة الأمن السيبراني الموحّدة' in result['result']['sections']['gaps']
    else:
        assert result['status'] == 'error' and result.get('error'), result
    with closing(app.get_db_direct()) as conn:
        assert tuple(conn.execute('SELECT content,sections_json,content_json FROM strategies WHERE id=146').fetchone()) == row_before


# Keep pillar diagnostics tied to the same real compiler/DQS admission rules.
def _pillar_diagnostic_sections(mutation=None):
    sections = provider_sections()
    pillar = 0
    lines = []
    for line in sections['pillars'].splitlines():
        if line.startswith('### '):
            pillar += 1
            line = f'### الركيزة {pillar}: ' + line[4:]
        lines.append(line)
    rows = [i for i, line in enumerate(lines)
            if line.startswith('| ') and not line.startswith('| المبادرة |')]
    first = rows[0]
    private_marker = 'خاص-بالفحص-لا-يسجل'
    if mutation == 'missing-title':
        lines = [line.replace('حوكمة ونموذج التشغيل', private_marker)
                 for line in lines]
    elif mutation in ('missing-owner', 'weak-description'):
        cells = lines[first].split('|')
        cells[1] = ' ' + private_marker + ' '
        cells[4 if mutation == 'missing-owner' else 2] = (
            ' ' if mutation == 'missing-owner' else ' وصف قصير ')
        lines[first] = '|'.join(cells)
    elif mutation == 'insufficient-total':
        del lines[first]
    elif mutation == 'too-many-per-pillar':
        lines[first:first] = [lines[first]] * 3
    sections['pillars'] = '\n'.join(lines)
    return sections


def _pillar_diagnostic_synthesize(application, sections, context):
    return application.synthesize_pillars_depth(
        sections, context.get('language', 'ar'), domain=context['domain'],
        fw_short=', '.join(SELECTED_FRAMEWORKS),
        generation_mode=context['generation_mode'], request_context=context)


@pytest.mark.parametrize('mutation,expected_code', [
    ('missing-title', 'pillar_required_title_missing:1'),
    ('missing-owner', 'rel32_provider_schema:pillar_initiatives:missing_value'),
    ('weak-description', 'weak_pillar_description'),
    ('insufficient-total', 'rel32_provider_schema:pillars:insufficient_rows:11'),
    ('too-many-per-pillar', 'pillar_initiative_count_invalid:6'),
])
def test_pillar_diagnostic_real_repair_reports_canonical_reason_without_source(
        source_repair_application, monkeypatch, mutation, expected_code):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    application = source_repair_application
    sections = _pillar_diagnostic_sections(mutation)
    before = deepcopy(sections)
    assert application._count_substantive_pillars(sections['pillars']) == 4
    assert len([body for _, body in application._extract_existing_pillars(sections['pillars'])
                if application._pillar_has_substantive_initiative(body)]) == 4
    assert not section_meets_provider_contract('pillars', sections['pillars'])
    prompts = []

    def response(prompt, **kwargs):
        prompts.append(prompt)
        return before['pillars']

    monkeypatch.setattr(application, 'generate_ai_content', response)
    with pytest.raises(application.RepairError) as caught:
        _pillar_diagnostic_synthesize(application, sections, _source_contract_context())
    message = str(caught.value)
    assert '4/3 substantive pillars and 4/3 with substantive initiative tables' in message
    assert expected_code in message
    assert len(prompts) == 1
    reason = prompts[0].split('سبب الإصلاح: ', 1)[1].split('\n', 1)[0]
    assert expected_code in reason
    for bounded_diagnostic in (reason, message):
        assert 'خاص-بالفحص-لا-يسجل' not in bounded_diagnostic
        assert '| ' not in bounded_diagnostic
        assert len(bounded_diagnostic) < 1600
    assert sections == before
    assert not section_meets_provider_contract('pillars', sections['pillars'])


def test_pillar_diagnostic_valid_repair_keeps_existing_admission_and_source(
        source_repair_application, monkeypatch):
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    application = source_repair_application
    sections = _pillar_diagnostic_sections('missing-title')
    valid = _pillar_diagnostic_sections()['pillars']
    other_sections = {key: value for key, value in sections.items() if key != 'pillars'}
    calls = []

    def response(prompt, **kwargs):
        calls.append(prompt)
        return valid

    monkeypatch.setattr(application, 'generate_ai_content', response)
    assert not section_meets_provider_contract('pillars', sections['pillars'])
    result = _pillar_diagnostic_synthesize(application, sections, _source_contract_context())
    assert result['rebuilt'] and result['pillars_after'] == 4
    assert sections['pillars'] == valid
    assert section_meets_provider_contract('pillars', sections['pillars'])
    assert {key: value for key, value in sections.items() if key != 'pillars'} == other_sections
    repeated = _pillar_diagnostic_synthesize(application, sections, _source_contract_context())
    assert not repeated['rebuilt'] and len(calls) == 1


@pytest.mark.parametrize('changes', [
    {'generation_mode': 'drafting'}, {'generation_mode': 'assurance'},
    {'requested_frameworks': []}, {'language': 'en'},
])
def test_pillar_diagnostic_other_contexts_keep_legacy_noop(
        source_repair_application, monkeypatch, changes):
    application = source_repair_application
    sections = _pillar_diagnostic_sections('missing-title')
    before = deepcopy(sections)
    context = dict(_source_contract_context(), **changes)

    def forbidden(*args, **kwargs):
        raise AssertionError('Out-of-scope source must remain a no-op')

    monkeypatch.setattr(application, 'generate_ai_content', forbidden)
    result = _pillar_diagnostic_synthesize(application, sections, context)
    assert not result['rebuilt']
    assert sections == before


def _pillar_parser_format(source, formatting):
    companion = (
        '| الدليل | الحالة |\n|---|---|\n'
        '| محضر اختبار الاستعادة | معتمد |\n'
        '| سجل تحديث خطة التعافي | معتمد |')
    if formatting == 'indented':
        return '\n'.join('  ' + line if line.startswith('|') else line
                         for line in source.splitlines())
    if formatting in ('companion', 'adjacent-companion'):
        return source.rstrip() + ('\n\n' if formatting == 'companion' else '\n') + companion
    if formatting == 'split-main-table':
        lines = source.splitlines()
        header = max(i for i, line in enumerate(lines) if line.startswith('| المبادرة |'))
        return '\n'.join(lines[:header + 4] + ['', 'تتمة المبادرات المعتمدة:', '',
                         lines[header], lines[header + 1], lines[header + 4]])
    if formatting == 'legacy-numbered':
        lines = []
        number = 0
        for line in source.splitlines():
            if line.startswith('| المبادرة |'):
                number = 0
                line = '| # ' + line
            elif line.startswith('|---'):
                line = '|---' + line
            elif line.startswith('| '):
                number += 1
                line = f'| {number} ' + line
            lines.append(line)
        return '\n'.join(lines)
    return source


@pytest.mark.parametrize('formatting', [
    'unchanged', 'indented', 'companion',
    'split-main-table', 'legacy-numbered',
])
def test_pillar_parser_formatting_preserves_exact_initiative_cells(formatting):
    from release_engine_v3.document_quality_spec import (
        _parse_pillar_initiative_rows, check_pillar_positive_model,
    )
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source = _pillar_diagnostic_sections()['pillars']
    expected = _parse_pillar_initiative_rows(source)
    candidate = _pillar_parser_format(source, formatting)
    before = candidate
    _, bound, errors = _canonicalize_provider_tables(candidate, 'pillar_initiatives', lang='ar')
    assert len(bound) == len(expected) == 12 and not errors
    assert _parse_pillar_initiative_rows(candidate) == expected
    assert check_pillar_positive_model(candidate, domain='cyber') == []
    assert section_meets_provider_contract('pillars', candidate)
    assert candidate == before


def test_pillar_parser_adjacent_header_keeps_compiler_column_guard():
    from release_engine_v3.document_quality_spec import _parse_pillar_initiative_rows
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source = _pillar_diagnostic_sections()['pillars']
    candidate = _pillar_parser_format(source, 'adjacent-companion')
    # Without a separating blank line, the existing compiler treats the
    # unequal-width companion as part of the table and must still reject it.
    _, bound, errors = _canonicalize_provider_tables(candidate, 'pillar_initiatives', lang='ar')
    assert len(bound) == len(_parse_pillar_initiative_rows(candidate)) == 12
    assert 'rel32_provider_schema:pillar_initiatives:column_count' in errors
    assert not section_meets_provider_contract('pillars', candidate)


@pytest.mark.parametrize('mutation', [
    'insufficient-total', 'missing-owner', 'weak-description', 'too-many-per-pillar',
])
def test_pillar_parser_formatting_keeps_real_quality_blockers(mutation):
    from release_engine_v3.document_quality_spec import (
        _parse_pillar_initiative_rows, check_pillar_positive_model,
    )
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    source = _pillar_diagnostic_sections(mutation)['pillars']
    candidate = _pillar_parser_format(_pillar_parser_format(source, 'companion'), 'indented')
    before = candidate
    parsed = _parse_pillar_initiative_rows(candidate)
    expected_rows = 11 if mutation == 'insufficient-total' else 15 if mutation == 'too-many-per-pillar' else 12
    assert len(parsed) == expected_rows
    codes = check_pillar_positive_model(candidate, domain='cyber')
    expected_code = {
        'insufficient-total': 'pillar_initiative_count_invalid:2',
        'missing-owner': 'pillar_owner_missing:',
        'weak-description': 'weak_pillar_description:',
        'too-many-per-pillar': 'pillar_initiative_count_invalid:6',
    }[mutation]
    assert any(code.startswith(expected_code) for code in codes)
    assert not section_meets_provider_contract('pillars', candidate)
    assert candidate == before


def test_pillar_parser_counts_all_legitimate_main_tables_for_upper_bound():
    from release_engine_v3.document_quality_spec import (
        _parse_pillar_initiative_rows, check_pillar_positive_model,
    )
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    source = _pillar_diagnostic_sections()['pillars']
    lines = source.splitlines()
    header = max(i for i, line in enumerate(lines) if line.startswith('| المبادرة |'))
    candidate = source + '\n\n' + '\n'.join(lines[header:header + 5])
    assert len(_parse_pillar_initiative_rows(candidate)) == 15
    assert 'pillar_initiative_count_invalid:6' in check_pillar_positive_model(candidate, domain='cyber')
    assert not section_meets_provider_contract('pillars', candidate)


_THIRD_TITLE = 'الهوية وحماية البيانات'
_ACCESS_DATA = 'إدارة الهوية والوصول وحماية البيانات'
_THIRD_HEAD = '### الركيزة 3: ' + _THIRD_TITLE


@pytest.mark.parametrize('heading', [
    '### الركيزة 3: إدارة الهوية والوصول وحماية البيانات',
    '### الركيزة ٣: حماية البيانات وإدارة الهوية والوصول',
    '### الركيزة الثالثة: إدارة الهويّات الرقمية والصلاحيات وأمن البيانات الحساسة',
    '### الركيزة 3: إدارة الهوية والوصول (IAM) وحماية البيانات — NCA DCC',
    '### الركيزة 3: إدارة الهويات والتحكم في الوصول وحماية البيانات',
    '### الركيزة ٣: حماية الهويات الرقمية والبيانات',
    '### ' + _THIRD_TITLE,  # Existing unnumbered native catalog.
])
def test_third_pillar_semantic_heading_preserves_native_provider_source(heading):
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading
    from release_engine_v3.pr146_provider_contract import (
        provider_pillar_contract_defects, section_meets_provider_contract,
    )
    sections = _pillar_diagnostic_sections()
    source = sections['pillars'].replace(_THIRD_HEAD, heading)
    assert not provider_pillar_contract_defects(source)
    assert section_meets_provider_contract('pillars', source)
    for check in (check_missing_pillars, check_pillars_after_strategic_heading):
        assert check(source, domain='cyber') == []
        flat = re.sub(r'^#{2,3} ', '', source, flags=re.MULTILINE)
        assert check(flat, domain='cyber') == []
    sections['pillars'] = source
    answer = compile_canonical_strategy_document(sections, _context())
    assert answer.passed, answer.blocking_errors
    assert any(p.heading == heading[4:] for p in answer.document.pillars)
    assert sum(p.pillar_family == heading[4:] for p in answer.document.pillar_initiatives) == 3


@pytest.mark.parametrize('wrong_heading', [
    '### الركيزة 3: إدارة الهوية والصلاحيات',
    '### الركيزة 3: حماية البيانات',
    '### الركيزة 3: الاستجابة للحوادث',
    '### الركيزة 2: ' + _ACCESS_DATA,
    '### الركيزة 4: ' + _THIRD_TITLE,
    '### ' + _ACCESS_DATA,  # Expanded alias requires the explicit ordinal.
    '### الركيزة 3: إعادة تقييم غياب إدارة الهوية والوصول وحماية البيانات',
])
def test_third_pillar_cannot_borrow_ordinal_or_capabilities(wrong_heading):
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading
    from release_engine_v3.pr146_provider_contract import (
        provider_pillar_contract_defects, section_meets_provider_contract,
    )
    source = _pillar_diagnostic_sections()['pillars'].replace(_THIRD_HEAD, wrong_heading)
    source += '\n\nدعم ' + _ACCESS_DATA + '\n| ' + _THIRD_TITLE + ' |'
    assert 'pillar_required_title_missing:3' in provider_pillar_contract_defects(source)
    assert not section_meets_provider_contract('pillars', source)
    assert check_missing_pillars(source, domain='cyber') == ['missing_pillars']
    assert check_pillars_after_strategic_heading(source, domain='cyber') == ['missing_pillars_after_heading']


@pytest.mark.parametrize('was_missing', [True, False])
def test_single_block_third_pillar_repair_preserves_siblings_and_rows(
        source_repair_application, monkeypatch, was_missing):
    sections = _pillar_diagnostic_sections()
    expected = sections['pillars']
    start, end = expected.index(_THIRD_HEAD), expected.index('### الركيزة 4:')
    third = expected[start:end].rstrip()
    original_third = '' if was_missing else expected[start:end].replace(_THIRD_TITLE, 'عنوان غير محدد', 1)
    sections['pillars'] = expected[:start] + original_third + expected[end:]
    calls = []
    def response(prompt, **kwargs):
        calls.append(prompt)
        return third
    monkeypatch.setattr(source_repair_application, 'generate_ai_content', response)
    result = _pillar_diagnostic_synthesize(source_repair_application, sections, _source_contract_context())
    assert result['rebuilt'] and sections['pillars'] == expected
    assert len(calls) == 1 and 'أكمل الركيزة الثالثة فقط' in calls[0]
    assert not _pillar_diagnostic_synthesize(
        source_repair_application, sections, _source_contract_context())['rebuilt']
    assert len(calls) == 1


@pytest.mark.parametrize('damage', ['other-block', 'narrative', 'row', 'sibling-row', 'missing-table'])
def test_targeted_pillar_failure_retains_entire_source(source_repair_application, monkeypatch, damage):
    app = source_repair_application
    sections = _pillar_diagnostic_sections()
    original = sections['pillars']
    third = original[original.index(_THIRD_HEAD):original.index('### الركيزة 4:')].strip()
    sections['pillars'] = original.replace(_THIRD_HEAD, '### الركيزة 3: عنوان غير محدد')
    before = deepcopy(sections)
    response = third
    if damage == 'other-block':
        response = original
    elif damage == 'narrative':
        response = response.replace('تربط حماية الهوية', 'تعزز حماية الهوية')
    elif damage == 'row':
        lines = response.splitlines()
        cells = lines[-1].split('|')
        cells[-2] = ' مالك جديد '
        lines[-1] = '|'.join(cells)
        response = '\n'.join(lines)
    elif damage == 'sibling-row':
        response += '\n' + original.splitlines()[-1]
    else:
        response = response.partition('|')[0]
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs: response)
    with pytest.raises(app.RepairError, match='pillar_3_'):
        _pillar_diagnostic_synthesize(app, sections, _source_contract_context())
    assert sections == before


def test_third_pillar_heading_cannot_come_from_another_section():
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading
    from release_engine_v3.pr146_provider_contract import provider_pillar_contract_defects
    source = _pillar_diagnostic_sections()['pillars'].replace(_THIRD_HEAD, '### الركيزة 3: الهوية')
    source += '\n\n## 4. تحليل الفجوات\n\n### الركيزة 3: ' + _ACCESS_DATA
    assert 'pillar_required_title_missing:3' in provider_pillar_contract_defects(source)
    for text in (source, re.sub(r'^#{2,3} ', '', source, flags=re.MULTILINE)):
        assert check_missing_pillars(text, domain='cyber') == ['missing_pillars']
        assert check_pillars_after_strategic_heading(text, domain='cyber') == ['missing_pillars_after_heading']


def test_third_pillar_rendered_framework_prefix_and_reversed_glyphs():
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading
    source = _pillar_diagnostic_sections()['pillars']
    flat = re.sub(r'^#{2,3} ', '', source, flags=re.MULTILINE)
    for title in ('NCA DCC — ' + _THIRD_TITLE, ('الركيزة 3: ' + _ACCESS_DATA)[::-1]):
        candidate = flat.replace(_THIRD_HEAD[4:], title)
        assert not check_missing_pillars(candidate, domain='cyber')
        assert not check_pillars_after_strategic_heading(candidate, domain='cyber')


@pytest.mark.parametrize('flat_heading,accepted', [
    (': إدارة الهوية والوصول وحماية البيانات3 الركيزة', True),
    (': حماية البيانات وإدارة الهوية والوصول٣ الركيزة', True),
    (': إدارة الهوية والوصول وحماية البيانات2 الركيزة', False),
    (': إدارة الهوية والوصول وحماية البيانات13 الركيزة', False),
    (': إدارة الهوية والوصول3 الركيزة', False),
    (': إدارة الهوية والوصول\nوحماية البيانات3 الركيزة', False),
    ('شرح: إدارة الهوية والوصول وحماية البيانات3 الركيزة', False),
    (': إدارة الهوية والوصول وحماية البيانات3 الركيزة في التقرير', False),
])
def test_rendered_pdf_bidi_requires_one_numbered_title_line(flat_heading, accepted):
    from release_engine.rel27_export_checks import check_missing_pillars
    from release_engine.rel28_route_evidence import check_pillars_after_strategic_heading
    from release_engine_v3.pr146_provider_contract import provider_pillar_contract_defects
    source = _pillar_diagnostic_sections()['pillars']
    flat = re.sub(r'^#{2,3} ', '', source, flags=re.MULTILINE)
    candidate = flat.replace(_THIRD_HEAD[4:], flat_heading)
    for check in (check_missing_pillars, check_pillars_after_strategic_heading):
        assert (not check(candidate, domain='cyber')) == accepted
    # Extraction order is specific to flat export evidence; it is never
    # accepted as a provider Markdown heading.
    markdown = source.replace(_THIRD_HEAD, '### ' + flat_heading)
    assert 'pillar_required_title_missing:3' in provider_pillar_contract_defects(markdown)


@pytest.mark.parametrize('case', ['title', 'missing-owner', 'missing-row', 'changed-fact', 'sibling-row'])
def test_existing_third_pillar_repair_does_not_require_reauthoring_its_narrative(
        source_repair_application, monkeypatch, case):
    from release_engine_v3.pr146_pillar_repair import third_pillar_repair_bounds
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract

    expected = _pillar_diagnostic_sections()['pillars']
    source = expected.replace(_THIRD_HEAD, '### الركيزة 3: اسم غير محسوم', 1)
    start, end = third_pillar_repair_bounds(source)
    block = source[start:end]
    table = block[block.index('| المبادرة |'):].rstrip()
    source_narrative = block[block.index('\n'):block.index('| المبادرة |')]
    first_row = table.splitlines()[2]
    if case in ('missing-owner', 'changed-fact'):
        cells = first_row.split('|')
        cells[-2] = ' — '
        source = source[:start] + block.replace(first_row, '|'.join(cells), 1) + source[end:]
    elif case in ('missing-row', 'sibling-row'):
        source = source[:start] + block.replace(first_row + '\n', '', 1) + source[end:]
    if case == 'changed-fact':
        fields = first_row.split('|')
        fields[3] = ' مخرج مختلف عن المخرج الأصلي '
        table = table.replace(first_row, '|'.join(fields), 1)
    elif case == 'sibling-row':
        table = table.replace(first_row, expected.splitlines()[-1], 1)

    section = {'pillars': source}
    calls = []

    def respond(prompt, **kwargs):
        calls.append(prompt)
        assert 'PILLAR_3_SOURCE_TARGET:' in prompt
        return _THIRD_HEAD if case == 'title' else _THIRD_HEAD + '\n\n' + table

    monkeypatch.setattr(source_repair_application, 'generate_ai_content', respond)
    if case in ('changed-fact', 'sibling-row'):
        with pytest.raises(source_repair_application.RepairError):
            _pillar_diagnostic_synthesize(source_repair_application, section, _source_contract_context())
        assert section['pillars'] == source
    else:
        context = _source_contract_context()
        if case == 'missing-owner':
            assert source_repair_application._pr146_repair_structural_provider_section(
                section, 'pillars', 'ar', context)
        else:
            assert _pillar_diagnostic_synthesize(source_repair_application, section, context)['rebuilt']
        repaired = section['pillars']
        assert section_meets_provider_contract('pillars', repaired)
        assert repaired.startswith(expected[:expected.index(_THIRD_HEAD)] + _THIRD_HEAD + source_narrative)
        assert repaired.endswith(expected[expected.index('### الركيزة 4:'):])
        if case == 'title':
            assert repaired == expected
        assert first_row in repaired
        if case == 'title':
            compilation = compile_canonical_strategy_document(
                {**_pillar_diagnostic_sections(), 'pillars': repaired}, _context())
            assert compilation.passed, compilation.blocking_errors
            assert sum(row.pillar_family == _THIRD_HEAD[4:]
                       for row in compilation.document.pillar_initiatives) == 3
    assert len(calls) == 1


@pytest.mark.parametrize('source_shape', ['absent', 'unrelated'])
def test_existing_third_pillar_heading_alone_cannot_create_unsupported_content(source_shape):
    from release_engine_v3.pr146_pillar_repair import (
        merge_third_pillar, third_pillar_prompt, third_pillar_repair_bounds,
    )
    expected = _pillar_diagnostic_sections()['pillars']
    start, end = expected.index(_THIRD_HEAD), expected.index('### الركيزة 4:')
    third = expected[start:end]
    if source_shape == 'absent':
        third = ''
    else:
        # Leave the true siblings intact. Only their titles/evidence still identify this scope.
        second = expected[expected.index('### الركيزة 2:'):start]
        third = '### الركيزة 3: اسم غير محسوم' + second[second.index('\n'):]
    source = expected[:start] + third + expected[end:]
    bounds = third_pillar_repair_bounds(source)
    assert bounds is not None
    assert 'PILLAR_3_SOURCE_TARGET:' not in third_pillar_prompt(source, {})
    with pytest.raises(ValueError, match='pillar_3_'):
        merge_third_pillar(source, bounds, _THIRD_HEAD)


def _scoped_gap_provider_fixture(kept=(1, 2, 7, 9)):
    """Keep the material gaps for a narrower assessment, not synthetic padding."""
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    from release_engine_v3.rel32_table_schema_binding import schema_header_labels, schema_keys

    sections = provider_sections()
    original = inspect_gap_guides(sections['gaps'])
    picked = [row for row in original.rows if int(row.gap_id) in kept]
    names = {row.gap_name for row in picked}
    sections['gaps'] = (
        '## تحليل الفجوات\n\n| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
        + '\n'.join(row.raw.rstrip() for row in picked)
        + '\n\n' + '\n\n'.join(original.valid_guide_blocks[row.gap_id] for row in picked)
    )

    def table(schema, filter_gap=False):
        _, rows, errors = _canonicalize_provider_tables(sections['traceability'], schema, lang='ar')
        assert not errors
        return '\n'.join([
            '| ' + ' | '.join(schema_header_labels(schema, 'ar')) + ' |',
            '| ' + ' | '.join('---' for _ in schema_header_labels(schema, 'ar')) + ' |',
            *('| ' + ' | '.join(row[key] for key in schema_keys(schema)) + ' |' for _, row in rows
              if not filter_gap or row['gap'] in names)])
    sections['traceability'] = ('## مصفوفة تتبع الأطر المرجعية\n\n'
                               + table('trace_fw_init') + '\n\n' + table('trace_fw_gap', True))
    return sections


@pytest.mark.parametrize('kept', [(1, 2, 7, 9), tuple(range(1, 11))])
def test_scoped_gap_counts_stay_bound_through_completeness_and_freeze(kept):
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.pr146_source_traceability import (
        REFERENCE_KEY, create_source_traceability_reference, validate_source_reference,
        validate_source_traceability,
    )
    from release_engine_v3.rel32_compiler import validate_provider_strategy_sections
    from release_engine_v3.rel32_complete_strategy_compiler import (
        compile_complete_cyber_ar_technical_strategy, evaluate_rel32_final_strategy_completeness,
    )

    sections = _scoped_gap_provider_fixture(kept)
    before = deepcopy(sections)
    reference = create_source_traceability_reference(
        sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting', requested_frameworks=SELECTED_FRAMEWORKS)
    assert validate_source_traceability(reference, sections['traceability']) == []
    assert not validate_provider_strategy_sections(sections, lang='ar', scoped_gaps=True)
    if len(kept) < 10:
        assert 'gaps' in validate_provider_strategy_sections(sections, lang='ar')
    compiled = compile_complete_cyber_ar_technical_strategy(sections, request_context={
        'domain': 'cyber', 'lang': 'ar', 'generation_mode': 'consulting', 'flags': {'rel32': True},
        'backend': {'provider_strategy_sections': sections, REFERENCE_KEY: reference,
                    'selected_frameworks': SELECTED_FRAMEWORKS},
    })
    assert not any('provider_schema:gaps' in error or 'gap_table' in error
                   or 'provider_source_traceability:' in error
                   for error in compiled.blocking_errors), compiled.blocking_errors
    restored = compiled.document.metadata[REFERENCE_KEY]
    frozen = compiled.legacy_sections
    assert validate_source_reference(restored, frozen, require_bound=True) == []
    assert tuple(int(row.gap_id) for row in inspect_gap_guides(frozen['gaps']).rows) == kept
    assert 'gaps:gap_table' in evaluate_rel32_final_strategy_completeness(
        frozen, scoped_gaps=True)['sections_present_after']
    assert sections == before


def test_scoped_gap_count_does_not_pass_missing_guide_or_trace_link():
    from release_engine_v3.pr146_gap_guides import inspect_gap_guides
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    from release_engine_v3.pr146_source_traceability import (
        create_source_traceability_reference, validate_source_traceability,
    )
    sections = _scoped_gap_provider_fixture()
    coverage = inspect_gap_guides(sections['gaps'])
    truncated = sections['gaps'].replace(coverage.valid_guide_blocks['9'], '')
    assert not section_meets_provider_contract('gaps', truncated)
    reference = create_source_traceability_reference(
        sections['gaps'], domain='cyber', lang='ar', document_type='strategy',
        doc_subtype='technical', generation_mode='consulting', requested_frameworks=SELECTED_FRAMEWORKS)
    trace = '\n'.join(line for line in sections['traceability'].splitlines()
                      if coverage.rows[-1].gap_name not in line)
    assert validate_source_traceability(reference, trace)
