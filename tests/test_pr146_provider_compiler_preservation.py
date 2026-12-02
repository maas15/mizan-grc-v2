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
