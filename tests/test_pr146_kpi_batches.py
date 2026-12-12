import json
import re

import pytest

from tests.test_pr146_arabic_source_preservation import (
    _contract_context, _run_structural_repair, _structural_sections, structural_application,
)
from release_engine_v3.pr146_kpi_guides import GUIDE_HEADING, accepted_guide_tables


def _guide_blocks(section):
    matches = list(GUIDE_HEADING.finditer(section))
    return {match.group('num_ar'): section[match.start():matches[index+1].start()
            if index + 1 < len(matches) else len(section)].strip()
            for index, match in enumerate(matches)}


@pytest.mark.parametrize('retained,partial,requests', [
    (4, False, [['5', '6', '7', '8'], ['9', '10', '11', '12']]),
    (9, True, [['9', '10', '11', '12']]),
])
def test_scoped_structural_repairs_only_current_guide_batch(
        structural_application, monkeypatch, retained, partial, requests):
    app = structural_application
    full = _structural_sections()['kpis']
    blocks = _guide_blocks(full)
    source = full[:full.index('#### دليل تقييم المؤشر رقم 1:')] + '\n\n'.join(
        blocks[str(number)] for number in range(1, retained + 1))
    if partial:
        text, name = blocks['9'].split('\n', 1)[0].split(': ', 1)
        source = source.replace(text + ': ' + name, text + ': **' + name + '**')
        source = source.split('| 3 | تحقق القياس 9-3')[0].rstrip()
    seen = []
    def provider(prompt, **kwargs):
        assert 'REQUESTED_KPI_GUIDES_JSON:\n' in prompt
        ids = [entry['row_num'] for entry in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        seen.append(ids)
        assert ids == requests[len(seen) - 1]
        return '\n\n'.join(blocks[key] for key in ids)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    result = sections['kpis']
    assert seen == requests and result.startswith(source)
    assert app._pr146_kpi_guides_complete(result, 'ar')
    assert len(accepted_guide_tables(result, 'ar')) == len(blocks)


def test_later_kpi_batch_failure_is_atomic(structural_application, monkeypatch):
    app = structural_application
    full = _structural_sections()['kpis']
    blocks = _guide_blocks(full)
    source = full[:full.index('#### دليل تقييم المؤشر رقم 5:')].rstrip()
    seen = []
    def provider(prompt, **kwargs):
        ids = [entry['row_num'] for entry in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        seen.append(ids)
        return '\n\n'.join(blocks[key] for key in (ids if len(seen) == 1 else ids[:-1]))
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    with pytest.raises(app.RepairError, match='kpi_guide_missing_response'):
        _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert len(seen) == 2 and sections == {'kpis': source}


def test_quota_exhaustion_during_second_batch_is_typed_and_atomic(structural_application, monkeypatch):
    app = structural_application
    full = _structural_sections()['kpis']
    blocks = _guide_blocks(full)
    source = full[:full.index('#### دليل تقييم المؤشر رقم 5:')].rstrip()
    calls = []
    exhausted = app.TokenQuotaExceededError(100, 100)
    def provider(prompt, **kwargs):
        ids = [entry['row_num'] for entry in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        calls.append(ids)
        if len(calls) == 2:
            raise exhausted
        return '\n\n'.join(blocks[key] for key in ids)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    with pytest.raises(app.TokenQuotaExceededError) as raised:
        _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert raised.value is exhausted and len(calls) == 2 and sections['kpis'] == source


@pytest.mark.parametrize('change_existing', [False, True])
def test_main_only_repair_protects_partial_row_before_asking_for_guides(
        structural_application, monkeypatch, change_existing):
    app = structural_application
    full = _structural_sections()['kpis']
    blocks = _guide_blocks(full)
    main = full.split('### أدلة تقييم مؤشرات الأداء')[0].rstrip()
    row = next(line for line in main.splitlines() if line.startswith('| 3 |'))
    cells = row.split('|')
    cells[-2] = ' — '
    source = full[:full.index('#### دليل تقييم المؤشر رقم 9:')].replace(row, '|'.join(cells)).rstrip()
    calls = []
    def provider(prompt, **kwargs):
        if 'REQUESTED_KPI_GUIDES_JSON:\n' not in prompt:
            calls.append('main')
            assert 'جدول مؤشرات الأداء الرئيسية فقط' in prompt and blocks['1'] not in prompt
            if change_existing:
                altered = row.split('|')
                altered[2] += ' مختلف '
                return main.replace(row, '|'.join(altered))
            return main
        ids = [entry['row_num'] for entry in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        calls.append(ids)
        return '\n\n'.join(blocks[key] for key in ids)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    if change_existing:
        with pytest.raises(app.RepairError, match='kpi_main_source_changed'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert calls == ['main'] and sections['kpis'] == source
    else:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert calls == ['main', ['9', '10', '11', '12']] and sections['kpis'] == full


@pytest.mark.parametrize('with_guides', [False, True])
def test_large_kpi_source_respects_call_budget_without_limiting_accepted_rows(
        structural_application, monkeypatch, with_guides):
    app = structural_application
    original = _structural_sections()['kpis']
    main, guides = original.split('### أدلة تقييم مؤشرات الأداء')
    base_row = next(line for line in main.splitlines() if line.startswith('| 1 |'))
    base_guide = _guide_blocks(original)['1']
    labels = ['إلغاء الحسابات الراكدة', 'فحص سلامة الصور', 'تدوير شهادات الخدمة',
              'ضبط اشتراكات التنبيه', 'تقسيم قنوات النسخ', 'توثيق الموافقات الفنية']
    for number, label in enumerate(labels, start=13):
        cells = [cell.strip() for cell in base_row.strip('|').split('|')]
        old_name, old_formula = cells[1], cells[4]
        cells[0], cells[1], cells[4] = str(number), label, f'(عدد حالات {label} / مجموع الحالات) × 100'
        main = main.rstrip() + '\n| ' + ' | '.join(cells) + ' |\n'
        guide = base_guide.replace('رقم 1:', f'رقم {number}:').replace(old_name, label).replace(old_formula, cells[4])
        guides = guides.rstrip() + '\n\n' + guide
    source = main.rstrip() + ('\n\n### أدلة تقييم مؤشرات الأداء' + guides if with_guides else '')
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    assert not provider_section_contract_defects('kpis', source, 'ar')
    def unexpected_generation(*args, **kwargs):
        pytest.fail('The guide budget must be validated before the first call')
    monkeypatch.setattr(app, 'generate_ai_content', unexpected_generation)
    sections = {'kpis': source}
    if with_guides:
        assert not _run_structural_repair(app, sections, 'kpis', _contract_context())
    else:
        with pytest.raises(app.RepairError, match='kpi_guide_call_budget_exceeded'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert sections == {'kpis': source}


@pytest.mark.parametrize('conflict', [False, True])
def test_source_heading_only_repairs_require_no_provider_call(
        structural_application, monkeypatch, conflict):
    app = structural_application
    full = _structural_sections()['kpis']
    if conflict:
        source = full.replace('#### دليل تقييم المؤشر رقم 9: ', '#### دليل تقييم المؤشر رقم 9: عنوان آخر ')
    else:
        source = full.replace('### أدلة تقييم مؤشرات الأداء\n\n', '', 1)
    def unexpected_generation(*args, **kwargs):
        pytest.fail('Never regenerate a complete or ambiguously bound source guide')
    monkeypatch.setattr(app, 'generate_ai_content', unexpected_generation)
    sections = {'kpis': source}
    if conflict:
        with pytest.raises(app.RepairError, match='kpi_guide_unbound_source_heading'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections['kpis'] == source
    else:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections['kpis'] == full and len(accepted_guide_tables(full, 'ar')) == 12


@pytest.mark.parametrize('presentation', ['arabic_digits_bidi', 'english_prefix', 'padded_digits', 'em_dash'])
def test_retains_four_unambiguously_bound_guides_instead_of_regenerating(
        structural_application, monkeypatch, presentation):
    app = structural_application
    full = _structural_sections()['kpis']
    blocks = _guide_blocks(full)
    source = full[:full.index('#### دليل تقييم المؤشر رقم 5:')].rstrip()
    for n in range(1, 5):
        original = f'#### دليل تقييم المؤشر رقم {n}: '
        if presentation == 'arabic_digits_bidi':
            localized = str(n).translate(str.maketrans('0123456789', '٠١٢٣٤٥٦٧٨٩'))
            alias = f'#### دليل تقييم المؤشر رقم \u200f{localized}\u200f： '
        elif presentation == 'english_prefix':
            alias = f'#### KPI #{n} Assessment Guide: '
        elif presentation == 'em_dash':
            alias = f'#### دليل تقييم المؤشر رقم {n} — '
        else:
            alias = f'#### دليل تقييم المؤشر رقم 0{n}: '
        source = source.replace(original, alias)
    requested = []

    def provider(prompt, **kwargs):
        keys = [entry['row_num'] for entry in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        requested.append(keys)
        return '\n\n'.join(blocks[key] for key in keys)

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert requested == [['5', '6', '7', '8'], ['9', '10', '11', '12']]
    assert sections['kpis'].startswith(source)
    assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')
    assert [table['number'] for table in accepted_guide_tables(sections['kpis'], 'ar')] == list(blocks)


@pytest.mark.parametrize('conflict', ['wrong_title', 'duplicate_alias', 'wrong_id'])
def test_localized_heading_still_cannot_reassign_or_duplicate_a_guide(
        structural_application, monkeypatch, conflict):
    app = structural_application
    full = _structural_sections()['kpis']
    header = '#### دليل تقييم المؤشر رقم 1: '
    if conflict == 'wrong_title':
        source = full.replace(header, '#### دليل تقييم المؤشر رقم ٠١: مؤشر مختلف ', 1)
        expected = 'kpi_guide_unbound_source_heading:indicator_label_mismatch'
    elif conflict == 'wrong_id':
        source = full.replace(header, '#### دليل تقييم المؤشر رقم ٩٩: ', 1)
        expected = 'kpi_guide_unbound_source_heading:unknown_id'
    else:
        source = full + '\n\n' + _guide_blocks(full)['1'].replace(header, '#### دليل تقييم المؤشر رقم ٠١: ')
        expected = 'kpi_guide_duplicate_source_block'

    def unexpected_generation(*args, **kwargs):
        pytest.fail('Ambiguous guide identity must not trigger generation')

    monkeypatch.setattr(app, 'generate_ai_content', unexpected_generation)
    sections = {'kpis': source}
    with pytest.raises(app.RepairError, match=expected):
        _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert sections == {'kpis': source}
    assert accepted_guide_tables(source, 'ar') == []


@pytest.mark.parametrize('title_suffix,closing', [
    ('', ' ####'), (' C#', '\t## '), (' #', ''), (' ####', ''), (' ####', ' ####'),
    (r' \#', ''), (r' \####', ' #'),
])
def test_atx_guide_binds_exact_source_label_and_preserves_literal_hashes(
        structural_application, title_suffix, closing):
    full = _structural_sections()['kpis']
    block = _guide_blocks(full)['2']
    heading = block.splitlines()[0]
    name = heading.split(': ', 1)[1]
    main, summary, guides = full.partition('### أدلة تقييم مؤشرات الأداء')
    main = main.replace('| ' + name + ' |', '| ' + name + title_suffix + ' |', 1)
    altered = guides.replace(heading + '\n', heading + title_suffix + closing + '\n', 1)
    source = main + summary + altered

    assert structural_application._pr146_kpi_guides_complete(source, 'ar')
    count, bound = structural_application._pr146_kpi_guide_sources(source, 'ar')
    raw = bound[('2', name + title_suffix)][0]
    assert count == len(bound) == 12
    assert source[raw['start']:raw['end']] == raw['markdown']
    assert raw['markdown'].splitlines()[0] == heading + title_suffix + closing
    exported = accepted_guide_tables(source, 'ar')[1]
    assert exported['title'] == heading.removeprefix('#### ') + title_suffix
    assert exported['markdown'] == block.replace(heading, heading + title_suffix, 1)


@pytest.mark.parametrize('number,suffix', [
    ('2', r' \####'), ('2', '####'), ('2', ' إضافي ####'), ('1', ' ####'), ('99', ' ####'),
])
def test_atx_guide_cannot_bind_a_different_label_or_id(structural_application, number, suffix):
    full = _structural_sections()['kpis']
    heading = _guide_blocks(full)['2'].splitlines()[0]
    source = full.replace(heading, heading.replace('رقم 2:', f'رقم {number}:') + suffix, 1)
    _, bound = structural_application._pr146_kpi_guide_sources(source, 'ar')
    assert len(bound) == 11
    assert accepted_guide_tables(source, 'ar') == []


@pytest.mark.parametrize('level', ['###', '####'])
def test_requested_guide_with_atx_markers_keeps_its_steps_and_formula(
        structural_application, monkeypatch, level):
    app = structural_application
    full = _structural_sections()['kpis']
    last = _guide_blocks(full)['12']
    heading = last.splitlines()[0]
    response = last.replace(heading, level + heading[4:] + ' ####', 1)
    source = full[:full.index(heading)].rstrip()
    monkeypatch.setattr(app, 'generate_ai_content', lambda *args, **kwargs: response)
    sections = {'kpis': source}
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert sections['kpis'].startswith(source)
    assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')
    assert accepted_guide_tables(sections['kpis'], 'ar')[-1]['markdown'] == last


@pytest.mark.parametrize('change_formula', [False, True])
def test_completion_reply_can_localize_an_id_but_cannot_change_its_formula(
        structural_application, monkeypatch, change_formula):
    app = structural_application
    full = _structural_sections()['kpis']
    source = full[:full.index('#### دليل تقييم المؤشر رقم 12:')].rstrip()
    last = _guide_blocks(full)['12'].replace(
        '#### دليل تقييم المؤشر رقم 12:', '#### دليل تقييم المؤشر رقم ١٢：', 1)
    requested = []

    def provider(prompt, **kwargs):
        requested.extend(row['row_num'] for row in
                         json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1]))
        if change_formula:
            return last.rsplit('**الصيغة:**', 1)[0] + '**الصيغة:** (5 / 8) × 100'
        return last

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    if change_formula:
        with pytest.raises(app.RepairError, match='kpi_guide_content_or_formula_invalid'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections == {'kpis': source}
    else:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections['kpis'].startswith(source)
        assert accepted_guide_tables(sections['kpis'], 'ar')[-1]['number'] == '12'
    assert requested == ['12']


@pytest.mark.parametrize('original', ['', '## 6. مؤشرات الأداء الرئيسية', '### مؤشرات الأداء:'])
def test_missing_kpi_header_and_native_cells_survive_markup_wrappers(
        structural_application, original):
    app = structural_application
    full = _structural_sections()['kpis']
    main = full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip()
    candidate = app._pr146_missing_kpi_section(
        original, 'تفضل النتائج.\n```md\n### جدول المؤشرات الرئيسية\n\n' + main + '\n```', 'ar')
    assert candidate == app._CANONICAL_SECTION_HEADINGS['ar']['kpis'] + '\n\n' + main


@pytest.mark.parametrize('issue', ['no-main', 'heading-only', 'wrong-family', 'duplicate-main', 'bad-separator',
                                   'wrong-width', 'foreign-table', 'unknown-heading', 'broken-fence'])
def test_missing_kpi_invalid_response_cannot_supply_main_table(structural_application, issue):
    app = structural_application
    full = _structural_sections()['kpis']
    main = full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip()
    lines = main.splitlines()
    bad = {
        'no-main': full[full.index('### أدلة تقييم مؤشرات الأداء'):],
        'heading-only': '## 6. مؤشرات الأداء الرئيسية',
        'wrong-family': '## 4. تحليل الفجوات\n' + main,
        'duplicate-main': main + '\n\n' + main,
        'bad-separator': '\n'.join([lines[0], lines[1].replace('---', '-'), *lines[2:]]),
        'wrong-width': main + '\n| 44 | قيمة |',
        'foreign-table': main + '\n\n| الخطر | الاحتمالية |\n|---|---|\n| خطر | مرتفع |',
        'unknown-heading': '## قسم خارجي\n' + main,
        'broken-fence': '```markdown\n' + main,
    }[issue]
    with pytest.raises(ValueError, match='kpi_main_|rel32_provider_schema:kpis:missing_table'):
        app._pr146_kpi_main_reply(bad, 'ar')
    if issue in ('wrong-width', 'bad-separator'):
        candidate = app._pr146_missing_kpi_section('', bad, 'ar')
        assert bad in candidate
        from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
        assert not section_meets_provider_contract('kpis', candidate, 'ar')
    else:
        with pytest.raises(ValueError):
            app._pr146_missing_kpi_section('', bad, 'ar')


def test_recovery_from_empty_kpi_source_uses_one_main_call_and_valid_returned_guides(
        structural_application, monkeypatch):
    app = structural_application
    source = _structural_sections()['kpis']
    source = source.replace(source.splitlines()[0], 'شرح قبل الجدول\n### مؤشرات الأداء', 1)
    calls = []

    def respond(prompt, **kwargs):
        calls.append(prompt)
        assert app._CANONICAL_SECTION_HEADINGS['ar']['kpis'] in prompt
        assert 'REQUESTED_KPI_GUIDES_JSON:' not in prompt
        return '```markdown\n' + source + '\n```'

    monkeypatch.setattr(app, 'generate_ai_content', respond)
    sections = {'kpis': ''}
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert len(calls) == 1
    assert sections['kpis'].startswith(app._CANONICAL_SECTION_HEADINGS['ar']['kpis'] + '\n\n|')
    assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')
    assert len(accepted_guide_tables(sections['kpis'], 'ar')) == 12


@pytest.mark.parametrize('partial', ['missing-cell', 'short-row', 'no-id'])
def test_staged_main_repair_keeps_good_rows_and_identifiable_partial_facts(structural_application, partial):
    from release_engine_v3.pr146_kpi_guides import merge_main_table
    from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
    app = structural_application
    full = _structural_sections()['kpis']
    main = full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip()
    lines = main.splitlines()
    cells = lines[2].split('|')
    if partial == 'missing-cell':
        cells[-2] = ' — '
    elif partial == 'short-row':
        cells.pop(-2)
    else:
        cells[1] = ' — '
    lines[2] = '|'.join(cells)
    source = app._pr146_missing_kpi_section('', '### جدول القياس\n' + '\n'.join(lines), 'ar')
    assert all(line in source for line in lines)
    assert not section_meets_provider_contract('kpis', source, 'ar')
    assert section_meets_provider_contract('kpis', merge_main_table(source, main), 'ar')
    # A provider replacement changing another source cell is refused,
    # whether it belongs to the partial row or an intact sibling row.
    for row_index in (2, 4):
        changed = main.splitlines()
        row = changed[row_index].split('|')
        row[2] = ' قياس مختلف '
        changed[row_index] = '|'.join(row)
        with pytest.raises(ValueError, match='kpi_main_source_changed'):
            merge_main_table(source, '\n'.join(changed))


def test_short_existing_kpi_source_and_guide_heading_are_kept_without_rerequests(structural_application):
    app = structural_application
    old = 'تحافظ الجهة على سجل القياس المعتمد.\n\n### أدلة تقييم مؤشرات الأداء'
    response = _structural_sections()['kpis']
    candidate = app._pr146_missing_kpi_section(old, response, 'ar')
    assert 'تحافظ الجهة على سجل القياس المعتمد.' in candidate
    assert candidate.count('### أدلة تقييم مؤشرات الأداء') == 1
    assert app._pr146_kpi_guides_complete(candidate, 'ar')
    assert len(accepted_guide_tables(candidate, 'ar')) == 12


@pytest.mark.parametrize('edges', ['none', 'leading', 'trailing', 'mixed'])
@pytest.mark.parametrize('title', ['## جدول مؤشرات الأداء الرئيسية (KPIs)', '## ٦. مؤشرات الأداء الرئيسية (KPIs)'])
def test_scoped_main_table_optional_outer_pipes_preserve_cell_facts(structural_application, title, edges):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    app = structural_application
    full = _structural_sections()['kpis']
    source = full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip()
    lines = source.splitlines()
    cells = lines[2].split('|')
    cells[2] += r' مصدر أ \| ب '
    lines[2] = '|'.join(cells)
    original = '\n'.join(lines)
    variants = []
    for index, line in enumerate(lines):
        strip = edges if edges != 'mixed' else ('none', 'leading', 'trailing')[index % 3]
        if strip in ('none', 'trailing'):
            line = line.removeprefix('|')
        if strip in ('none', 'leading'):
            line = line.removesuffix('|')
        variants.append(line)
    text = title + '\n\n' + '\n'.join(variants) + '\nتعليق توضيحي | بعد اكتمال الصفوف'
    result = app._pr146_missing_kpi_section('', text, 'ar')
    assert 'تعليق توضيحي' not in result
    assert r'مصدر أ \| ب' in result
    canonical = lambda val: _canonicalize_provider_tables(val, 'kpi_main', lang='ar', preserve_row_numbers=True)[1:]
    assert canonical(result) == canonical(original)


@pytest.mark.parametrize('issue', ['unrelated', 'unknown-title', 'wrong-separator', 'prose', 'double-main'])
def test_optional_outer_pipes_do_not_admit_other_sections_or_tables(structural_application, issue):
    app = structural_application
    full = _structural_sections()['kpis']
    main = '\n'.join(line.strip('|') for line in
                     full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip().splitlines())
    source = {
        'unrelated': main + '\n\nالخطر | المالك\n---|---\nتسريب | مدير',
        'unknown-title': '## ٧. تقييم الثقة\n\n' + main,
        'wrong-separator': main.replace('---', '.', 1),
        'prose': 'عبارة عارضة | عبارة أخرى\nتتضمن أسماء | مؤشرات وقياسات',
        'double-main': main + '\n\n' + main,
    }[issue]
    with pytest.raises(ValueError):
        app._pr146_missing_kpi_section('', source, 'ar')


def test_structural_stage_reuses_existing_borderless_main_with_no_second_main_request(
        structural_application, monkeypatch):
    app = structural_application
    full = _structural_sections()['kpis']
    head, marker, guides = full.partition('### أدلة تقييم مؤشرات الأداء')
    bare = '\n'.join(line.strip('|') if line.startswith('|') else line for line in head.splitlines())
    sections = {'kpis': bare + '\n\n' + marker + guides}
    def unexpected(*args, **kwargs):
        pytest.fail('A numbered existing main table and its guides do not require another provider call')
    monkeypatch.setattr(app, 'generate_ai_content', unexpected)
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')


def test_missing_optional_border_source_preserves_escaped_final_cell_and_partial_row(structural_application):
    from release_engine_v3.pr146_kpi_guides import merge_main_table
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    app = structural_application
    full = _structural_sections()['kpis']
    rows = full[full.index('|'):full.index('### أدلة تقييم مؤشرات الأداء')].strip().splitlines()
    # One owner ends in a literal pipe next to the optional closing delimiter.
    original_owner = rows[2].rstrip(' |').split('|')[-1].strip()
    rows[2] = rows[2].rstrip(' |') + r'\||'
    intact = '\n'.join(rows)
    rows[3] = '|'.join(rows[3].split('|')[:-2]) + '|'
    bare = '\n'.join(row.removeprefix('|') for row in rows)
    staged = app._pr146_missing_kpi_section('', bare, 'ar')
    _, good_rows, _ = _canonicalize_provider_tables(staged, 'kpi_main', lang='ar', preserve_row_numbers=True)
    assert good_rows[0][1]['owner'] == original_owner + '|'
    repaired = app._pr146_kpi_main_reply(intact, 'ar')
    assert merge_main_table(staged, repaired)
    with pytest.raises(ValueError, match='kpi_main_source_changed'):
        merge_main_table(staged, repaired.replace(original_owner + r'\|', original_owner, 1))


def _fourteen_kpis_with_partial_main():
    original = _structural_sections()['kpis']
    main = original.split('### أدلة تقييم مؤشرات الأداء')[0].rstrip()
    blocks = _guide_blocks(original)
    base = next(line for line in main.splitlines() if line.startswith('| 1 |'))
    # Nonsequential source identities prove that overflow selections are
    # not inferred from ordinal row positions.
    for number, label in (('٤٢', 'إلغاء الحسابات الراكدة'), ('57', 'فحص سلامة الصور')):
        cells = [cell.strip() for cell in base.strip('|').split('|')]
        name, formula = cells[1], cells[4]
        cells[0], cells[1], cells[4] = number, label, f'(عدد حالات {label} / مجموع الحالات) × 100'
        main += '\n| ' + ' | '.join(cells) + ' |'
        blocks[number] = blocks['1'].replace('رقم 1:', f'رقم {number}:').replace(name, label).replace(formula, cells[4])
    old = next(line for line in main.splitlines() if line.startswith('| 3 |'))
    partial = old.split('|')
    partial[-2] = ' — '
    return main.replace(old, '|'.join(partial)), main, blocks


@pytest.mark.parametrize('supplied,seed,success', [
    (['٤٢', '57'], [], True), (['2', '8'], [], True), ([], [], False),
    (['57'], ['1'], True), (['57'], ['3'], True), ([], ['1', '2'], True),
])
def test_fourteen_kpis_bind_overflow_by_id_before_spending_remaining_budget(
        structural_application, monkeypatch, supplied, seed, success):
    app = structural_application
    source, main, blocks = _fourteen_kpis_with_partial_main()
    summary = '\n\n### أدلة تقييم مؤشرات الأداء\n\n'
    if seed:
        source += summary + '\n\n'.join(blocks[key] for key in seed)
    sections = {'kpis': source}
    calls = []
    def provider(prompt, **kwargs):
        if not calls:
            marker = 'REQUESTED_MAIN_KPI_GUIDES_JSON:\n'
            overflow = json.loads(prompt.split(marker, 1)[1]) if marker in prompt else []
            wanted = ['٤٢', '57'] if not seed else (['57'] if len(seed) == 1 else [])
            assert [item['row_num'] for item in overflow] == wanted
            assert all(item['indicator'] in blocks[item['row_num']] for item in overflow)
            assert ('جدول مؤشرات الأداء الرئيسية فقط' in prompt) == (not wanted)
            calls.append('main')
            return main + (summary + '\n\n'.join(blocks[key] for key in supplied) if supplied else '')
        ids = [item['row_num'] for item in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        assert not (set(ids) & (set(seed) | set(supplied))) and 1 <= len(ids) <= 4
        calls.append(ids)
        return '\n\n'.join(blocks[key] for key in ids)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    if not success:
        with pytest.raises(app.RepairError, match='kpi_guide_call_budget_exceeded'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert len(calls) == 1 and sections == {'kpis': source}
    else:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert len(calls) == 4
        assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')
        assert list(_guide_blocks(sections['kpis'])) == seed + [key for key in blocks if key not in seed]
        assert all(_guide_blocks(sections['kpis'])[key] == value for key, value in blocks.items())


def test_invalid_offered_overflow_cannot_credit_a_different_source_formula(
        structural_application, monkeypatch):
    app = structural_application
    source, main, blocks = _fourteen_kpis_with_partial_main()
    sections, calls = {'kpis': source}, []
    wrong_formula = blocks['57'].split('**الصيغة:**')[0] + '**الصيغة:** معادلة أخرى'
    def provider(prompt, **kwargs):
        calls.append(prompt)
        assert 'REQUESTED_MAIN_KPI_GUIDES_JSON:' in prompt
        return main + '\n\n' + blocks['٤٢'] + '\n\n' + wrong_formula
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    with pytest.raises(app.RepairError, match='kpi_guide_call_budget_exceeded'):
        _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert sections == {'kpis': source} and len(calls) == 1


def _control_indicator(code, number):
    return [str(number), f'نسبة امتثال ضوابط NCA {code}', 'KPI', '95%',
            f'(عدد ضوابط NCA {code} المستوفاة / إجمالي ضوابط NCA {code} المنطبقة) × 100',
            f'سجل تقييم الضوابط NCA {code}', 'شهري', 'مالك سجل القياس']


def _replace_compliance_rows(rows):
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    source = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء')[0].strip()
    _, original, _ = _canonicalize_provider_tables(source, 'kpi_main', lang='ar')
    compliance_id = next(row['row_num'] for _, row in original if 'نسبة امتثال الضوابط' in row['indicator'])
    assert rows[0][0] == compliance_id
    lines = [line for line in source.splitlines() if not line.startswith(f'| {compliance_id} |')]
    lines.extend('| ' + ' | '.join(row) + ' |' for row in rows)
    return '\n'.join(lines)


@pytest.mark.parametrize('change', ['disjoint', 'same-code', 'outside-token', 'contradictory-source',
                                    'same-formula', 'same-label', 'missing-denominator-scope',
                                    'source-only', 'overlapping-codes', 'scope-list-only',
                                    'overlapping-subset', 'excluded-cohort', 'true-duplicate-with-different-target'])
def test_compliance_populations_agree_at_provider_and_document_gates(change):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    first, second = _control_indicator('ECC', 2), _control_indicator('DCC', 13)
    if change == 'same-code':
        second = _control_indicator('ECC', 13)
        second[1] += ' للمتابعة'
    elif change == 'outside-token':
        second = _control_indicator('DCCX', 13)
    elif change == 'contradictory-source':
        second[5] = first[5]
    elif change == 'same-formula':
        second[4] = first[4]
    elif change == 'same-label':
        second[1] = first[1]
    elif change == 'missing-denominator-scope':
        second[4] = second[4].replace('إجمالي ضوابط NCA DCC', 'إجمالي الضوابط')
    elif change == 'source-only':
        second[4] = '(عدد الضوابط المستوفاة / إجمالي الضوابط واجبة التطبيق) × 100'
    elif change == 'overlapping-codes':
        second = _control_indicator('ECC وNCA DCC', 13)
    elif change == 'scope-list-only':
        second[4] = 'NCA DCC / NCA DCC'
    elif change == 'excluded-cohort':
        second[4] = second[4].replace('ضوابط NCA DCC', 'ضوابط خارج نطاق NCA DCC')
    elif change == 'overlapping-subset':
        first = _control_indicator('ECC وNCA DCC', 2)
    elif change == 'true-duplicate-with-different-target':
        second = _control_indicator('ECC', 13)
        second[3] = '40%'

    main = _replace_compliance_rows([first, second])
    defects = provider_section_contract_defects('kpis', main)
    document_defects = check_duplicate_metric_labels(main, canonical_kpis=main)
    if change == 'disjoint':
        assert not defects and not document_defects
    else:
        assert 'kpi_duplicate_metric_labels' in defects and 'duplicate_compliance' in document_defects
    if change == 'true-duplicate-with-different-target':
        assert 'conflicting_kpi_targets' in document_defects


def test_scoped_compliance_is_not_erased_when_a_different_family_requires_legacy_repair():
    from release_engine.kpi_model import repair_kpi_canonical_families
    original = _replace_compliance_rows([_control_indicator('ECC', 2), _control_indicator('DCC', 13)])
    response, diag = repair_kpi_canonical_families({'kpis': original}, lang='ar', backend={'domain': 'cyber'})
    for code in ('ECC', 'DCC'):
        assert _control_indicator(code, 2)[1] in response['kpis']
    assert not diag['duplicate_metric_labels_after']


def test_operational_compliance_uses_bound_measure_then_requests_only_guides(structural_application):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    full = _structural_sections()['kpis']
    _, rows, _ = _canonicalize_provider_tables(full, 'kpi_main', lang='ar')
    name = next(row['indicator'] for _, row in rows if 'نسبة تشفير البيانات الحساسة' in row['indicator'])
    full = full.replace(name, 'نسبة امتثال تشفير مجموعات البيانات الحساسة')
    main = full.split('### أدلة تقييم مؤشرات الأداء')[0].rstrip()
    assert not provider_section_contract_defects('kpis', main)
    assert not check_duplicate_metric_labels(main, canonical_kpis=main)
    guides = _guide_blocks(full)
    requests = []

    def provider(**kwargs):
        assigned = list(kwargs['kpi_guide_request']['pending'])
        requests.append(assigned)
        return '\n\n'.join(guides[row] for row in assigned)

    result = structural_application._pr146_structural_kpi_candidate(main, 'ar', provider)
    assert requests == [[str(i) for i in range(offset, offset + 4)] for offset in (1, 5, 9)]
    assert result.startswith(main) and structural_application._pr146_kpi_guides_complete(result, 'ar')
    # The same encryption measurement under a second name still collides.
    operational = next(line for line in main.splitlines() if 'نسبة امتثال تشفير' in line)
    duplicate = operational.replace('| 10 |', '| 13 |').replace('نسبة امتثال تشفير', 'نسبة تشفير')
    assert 'duplicate_encryption' in check_duplicate_metric_labels(
        main + '\n' + duplicate, canonical_kpis=main + '\n' + duplicate)

def test_immutable_compliance_repeats_fail_without_requesting_a_rewrite(structural_application, capsys):
    source = _replace_compliance_rows([_control_indicator('ECC', 2), _control_indicator('ECC', 13)])
    requests = []
    with pytest.raises(structural_application.RepairError, match='immutable_compliance_duplicate_row_ids=2,13'):
        structural_application._pr146_structural_kpi_candidate(source, 'ar', lambda **args: requests.append(args))
    assert not requests
    assert 'stage=source_conflict family=compliance row_ids=2,13' in capsys.readouterr().out


def test_unresolved_overlap_in_complete_source_fails_without_a_paid_table_reprint(structural_application):
    rows = [_control_indicator('ECC', 2), _control_indicator('ECC', 13)]
    rows[1][1] += ' للمتابعة'
    rows[1][5] = 'سجل أدلة منفصل لنطاق آخر'
    source = _replace_compliance_rows(rows)
    with pytest.raises(structural_application.RepairError, match='kpi_immutable_metric_conflict') as exc:
        structural_application._pr146_structural_kpi_candidate(
            source, 'ar', lambda **kwargs: pytest.fail('A full rewrite cannot change the original measures'))
    assert exc.value.section == 'kpis' and 'kpi_duplicate_family:compliance' in str(exc.value)
    assert 'guide_coverage' not in str(exc.value)


def test_different_original_source_registers_do_not_get_declared_immutable_duplicates():
    from release_engine_v3.pr146_provider_contract import immutable_compliance_duplicate_ids
    rows = [_control_indicator('ECC', 2), _control_indicator('ECC', 13)]
    rows[1][5] = 'سجل أدلة منفصل لنطاق آخر'
    source = _replace_compliance_rows(rows)
    assert not immutable_compliance_duplicate_ids(source, 'ar')


def test_same_control_scope_and_equation_with_two_titles_cannot_be_reprinted_into_distinct_measures(
        structural_application):
    first, second = _control_indicator('ECC', 2), _control_indicator('ECC', 13)
    second[1] += ' للمتابعة الفصلية'
    source = _replace_compliance_rows([first, second])
    with pytest.raises(structural_application.RepairError, match='immutable_compliance_duplicate_row_ids=2,13'):
        structural_application._pr146_structural_kpi_candidate(
            source, 'ar', lambda **kwargs: pytest.fail('No missing value or new denominator to request'))


@pytest.mark.parametrize('supplied', [[], ['1', '2']])
def test_new_main_table_requests_guides_by_validated_rows_and_reuses_supplied_guides(
        structural_application, monkeypatch, supplied):
    app = structural_application
    full = _structural_sections()['kpis']
    main, _, _ = full.partition('### أدلة تقييم مؤشرات الأداء')
    blocks = _guide_blocks(full)
    calls = []
    def provider(prompt, **kwargs):
        if not calls:
            assert 'خطة الجدول الجديد' in prompt and 'اختم الرد بعد آخر صف في الجدول' in prompt
            assert '#### دليل تقييم المؤشر رقم N' not in prompt
            assert 'اجمع متابعة امتثال الضوابط المختارة في مؤشر واحد' in prompt
            assert 'موقع استضافة متحقق منه' in prompt
            calls.append(supplied)
            if supplied:
                return main + '\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(blocks[i] for i in supplied)
            return main
        requested = json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])
        ids = [row['row_num'] for row in requested]
        calls.append(ids)
        return '\n\n'.join(blocks[key] for key in ids)
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    context = _contract_context()
    domain = app.get_strategy_domain_context(context['domain'], 'ar', selected_frameworks=context['frameworks'])
    raw = app.ai_repair_strategy_section(
        'kpis', {'kpis': ''}, 'ar', domain, kpi_main_only=True, generation_mode='consulting',
        request_context=context)
    staged = app._pr146_missing_kpi_section('', raw, 'ar')
    sections = {'kpis': staged}
    assert _run_structural_repair(app, sections, 'kpis', context)
    assert len(calls) == 4 and [i for batch in calls for i in batch] == list(blocks)
    assert _guide_blocks(sections['kpis']) == blocks


def test_source_binding_reports_field_names_without_reporting_cell_contents(capsys):
    from release_engine_v3.pr146_kpi_guides import merge_main_table
    main = _structural_sections()['kpis'].partition('### أدلة تقييم مؤشرات الأداء')[0]
    row = next(line for line in main.splitlines() if line.startswith('| 3 |'))
    cells = row.split('|')
    cells[-2] = ' مالك مختلف للاختبار '
    with pytest.raises(ValueError, match='kpi_main_source_changed'):
        merge_main_table(main, main.replace(row, '|'.join(cells)))
    output = capsys.readouterr().out
    assert 'row_id=3' in output and 'differing_columns=owner' in output
    assert 'للاختبار' not in output and row.split('|')[2].strip() not in output


def test_distinct_controls_and_findings_need_grouped_operations_in_the_formula():
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    control = _control_indicator('ECC', 2)
    finding = ['13', 'نسبة إغلاق ملاحظات امتثال ضوابط NCA ECC', 'KPI', '95%',
               '(عدد ملاحظات الامتثال المغلقة / إجمالي ملاحظات الامتثال) × 100',
               'سجل ملاحظات التدقيق', 'شهري', 'المدقق الداخلي']
    assert not provider_section_contract_defects('kpis', _replace_compliance_rows([control, finding]))
    finding[4] = control[4]
    assert 'kpi_duplicate_metric_labels' in provider_section_contract_defects(
        'kpis', _replace_compliance_rows([control, finding]))


@pytest.mark.parametrize('numerator', ['عدد ضوابط التشفير المكتملة', 'عدد الحسابات المشفرة',
                                      'عدد الحسابات المشفرة في سجل البيانات'])
def test_mismatched_numerator_cannot_disambiguate_compliance(numerator):
    from release_engine.kpi_compliance import compliance_measure
    row = {'name': 'نسبة امتثال تشفير مجموعات البيانات الحساسة',
           'formula': f'{numerator} / إجمالي مجموعات البيانات', 'source': 'سجل البيانات'}
    assert not compliance_measure(row).operational_family


def _fourteen_measured_rows():
    first, second = _control_indicator('ECC', 2), _control_indicator('DCC', 13)
    for row in (first, second):
        row[4] = row[4].replace('المستوفاة', 'المنفّذة')
    main = _replace_compliance_rows([first, second])
    training = ['7', 'نسبة إكمال الموظفين تدريب التوعية الأمنية', 'KPI', '97%',
                'عدد الموظفين الذين أكملوا تدريب التوعية / إجمالي الموظفين المستهدفين بالتدريب × 100',
                'سجل دورات تدريب الموظفين', 'ربع سنوي', 'مدير التعلم']
    clicks = ['14', 'معدل النقر على روابط التصيد في رسائل المحاكاة', 'KRI', '≤ 3%',
              'عدد رسائل محاكاة التصيد التي نقر المستلمون على روابطها / إجمالي رسائل المحاكاة المسلمة × 100',
              'سجل رسائل محاكاة التصيد', 'شهري', 'مدير التوعية']
    text = lambda row: '| ' + ' | '.join(row) + ' |'
    main = '\n'.join(text(training) if line.startswith('| 7 |') else line for line in main.splitlines())
    return main + '\n' + text(clicks), training, clicks


@pytest.mark.parametrize('mutation', [
    '', 'same_event', 'label_only', 'wrong_units', 'unbound_denominator', 'same_label', 'negative_control',
    'second_count_only', 'filtered_denominator',
])
def test_fourteen_independent_measures_require_bound_outcomes_and_populations(mutation):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    main, training, clicks = _fourteen_measured_rows()
    if mutation == 'same_event':
        main = main.replace(clicks[1], training[1] + ' السنوي').replace(clicks[4], training[4])
    elif mutation == 'label_only':
        main = main.replace(clicks[4], training[4])
    elif mutation == 'wrong_units':
        main = main.replace('عدد رسائل محاكاة التصيد', 'عدد الموظفين الذين تلقوا رسائل محاكاة التصيد')
    elif mutation == 'unbound_denominator':
        main = main.replace('إجمالي رسائل المحاكاة المسلمة', 'إجمالي الحالات')
    elif mutation == 'second_count_only':
        main = main.replace('عدد رسائل محاكاة التصيد', 'عدد الأنظمة مع عدد رسائل محاكاة التصيد')
    elif mutation == 'filtered_denominator':
        main = main.replace('إجمالي رسائل المحاكاة المسلمة', 'إجمالي رسائل المحاكاة المسلمة التي حصل النقر عليها')
    elif mutation == 'same_label':
        main = main.replace(clicks[1], training[1])
    elif mutation == 'negative_control':
        main = main.replace('ضوابط NCA DCC المنفّذة', 'ضوابط NCA DCC غير المنفّذة')
    provider_defects = provider_section_contract_defects('kpis', main)
    document_defects = check_duplicate_metric_labels(main, canonical_kpis=main)
    if not mutation:
        assert not provider_defects and not document_defects
    else:
        family = 'compliance' if mutation == 'negative_control' else 'awareness_phishing'
        assert 'kpi_duplicate_family:' + family in provider_defects
        assert 'duplicate_' + family in document_defects


def test_distinct_awareness_outcomes_survive_legacy_repair_of_another_family():
    from release_engine.kpi_model import repair_kpi_canonical_families
    main, training, clicks = _fourteen_measured_rows()
    extra = next(line for line in main.splitlines() if line.startswith('| 1 |')).replace('| 1 |','| 15 |',1)
    result, _ = repair_kpi_canonical_families({'kpis': main+'\n'+extra}, lang='ar', backend={'domain': 'cyber'})
    for row in (training, clicks):
        assert row[1] in result['kpis'] and row[4] in result['kpis']


@pytest.mark.parametrize('level', ['####', '###'])
def test_extended_action_headers_in_main_with_requested_overflow_keep_independent_facts(
        structural_application, monkeypatch, level):
    app = structural_application
    source, main, blocks = _fourteen_kpis_with_partial_main()
    sections, calls = {'kpis': source}, []
    header = '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |'
    alias = '| رقم الخطوة | الإجراء | الأداة أو النظام | المسؤول عن التنفيذ | الناتج المتوقع |'
    def provider(prompt, **kwargs):
        overflow = 'REQUESTED_MAIN_KPI_GUIDES_JSON:\n' in prompt
        key = 'REQUESTED_MAIN_KPI_GUIDES_JSON:\n' if overflow else 'REQUESTED_KPI_GUIDES_JSON:\n'
        wanted = [r['row_num'] for r in json.loads(prompt.split(key)[1])]
        calls.append(wanted)
        selected = '\n\n'.join(blocks[i].replace(header,alias).replace('#### ',level+' ',1) for i in wanted)
        return (main+'\n\n' if overflow else '') + selected
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    assert _run_structural_repair(app, sections, 'kpis', _contract_context())
    guides = accepted_guide_tables(sections['kpis'], 'ar')
    assert len(calls)==4 and len(guides)==14
    for g in guides:
        assert g['markdown'] == blocks[g['number']]


@pytest.mark.parametrize('bad_header', [
    '| رقم الخطوة | الإجراء | أداة خارجية ذات محتوى خاص | المسؤول عن التنفيذ | الناتج المتوقع |',
    '| رقم الخطوة | الإجراء | الناتج المتوقع | المسؤول عن التنفيذ | الأداة أو النظام |',
    '| الرقم | الحالة | العنصر |',
])
def test_extra_or_wrongly_bound_guide_table_logs_structure_only(structural_application, capsys, bad_header):
    _, main, blocks = _fourteen_kpis_with_partial_main()
    canonical = '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |'
    bad = blocks['57'].replace(canonical,bad_header)
    if len(bad_header.strip('|').split('|')) == 3:
        bad = bad.replace('|---|---|---|---|---|','|---|---|---|')
    with pytest.raises(ValueError, match='kpi_main_unrelated_table'):
        structural_application._pr146_kpi_main_reply(main+'\n\n'+bad,'ar')
    out=capsys.readouterr().out
    assert 'rejected=kpi_main_unrelated_table' in out and 'numbered_guide_before=1' in out
    assert bad_header not in out and 'ذات محتوى خاص' not in out


@pytest.mark.parametrize('alter', ['id', 'label'])
def test_alternate_guide_heading_cannot_bind_when_its_source_row_differs(structural_application, alter):
    _, main, blocks = _fourteen_kpis_with_partial_main()
    guide = blocks['57'].replace('#### ', '### ', 1)
    if alter == 'id':
        guide = guide.replace('رقم 57:', 'رقم 999:', 1)
    else:
        guide = guide.replace('رقم 57:', 'رقم 57: اسم آخر', 1)
    with pytest.raises(ValueError, match='kpi_guide_unbound_source_heading'):
        structural_application._pr146_kpi_main_reply(main+'\n\n'+guide,'ar')


@pytest.mark.parametrize('existing,damage,expected_calls', [
    ([], False, 1), (['1', '2'], False, 4), (['1', '2'], True, 2),
])
def test_unrelated_main_table_can_retry_only_if_original_guides_fit_strict_budget(
        structural_application, monkeypatch, existing, damage, expected_calls):
    app = structural_application
    source, main, blocks = _fourteen_kpis_with_partial_main()
    if existing:
        source += '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(blocks[k] for k in existing)
    sections = {'kpis': source}
    calls = []
    extra = '\n\n| المخاطر | طريقة المتابعة |\n|---|---|\n| خسارة النسخة | سجل المخاطر |'
    marker = 'REQUESTED_MAIN_KPI_GUIDES_JSON:\n'

    def provider(prompt, **kwargs):
        calls.append(prompt)
        if len(calls) == 1:
            assert 'KPI_MAIN_VALIDATION_CODES: ' in prompt
            if not existing:
                assert '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n|---|---|---|---|---|' in prompt
                assert [r['row_num'] for r in json.loads(prompt.split(marker)[1])] == ['٤٢', '57']
            return main + extra
        if len(calls) == 2:
            assert 'kpi_main_unrelated_table' in prompt and marker in prompt
            ids = [r['row_num'] for r in json.loads(prompt.split(marker)[1])]
            assert ids == ['11', '12', '٤٢', '57']
            if damage:
                return main + extra
            return main + '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + '\n\n'.join(blocks[i] for i in ids)
        ids = [r['row_num'] for r in json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])]
        assert ids == (['3', '4', '5', '6'] if len(calls) == 3 else ['7', '8', '9', '10'])
        return '\n\n'.join(blocks[i] for i in ids)

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    if existing and not damage:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert app._pr146_kpi_guides_complete(sections['kpis'], 'ar')
        assert _guide_blocks(sections['kpis']) == blocks
    else:
        with pytest.raises(app.RepairError, match='kpi_main_unrelated_table'):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections['kpis'] == source
    assert len(calls) == expected_calls


def test_mixed_main_prompt_keeps_duplicate_reasons_source_ids_and_exact_step_schema(
        structural_application, monkeypatch):
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    app = structural_application
    source, _, _ = _fourteen_kpis_with_partial_main()
    names = {line.split('|')[1].strip(): line.split('|')[2].strip()
             for line in source.splitlines() if line.startswith('|') and line.split('|')[1].strip().isdecimal()}
    source = source.replace(names['٤٢'], names['2']).replace(names['57'], names['7'])
    expected = {'kpi_duplicate_metric_labels', 'kpi_duplicate_family:compliance',
                'kpi_duplicate_family:awareness_phishing'}
    expected.update({'rel32_provider_schema:kpi_main:missing_value'})
    assert set(provider_section_contract_defects('kpis', source)) == expected

    class PromptCaptured(BaseException):
        pass

    def provider(prompt, **kwargs):
        codes = re.search(r'^KPI_MAIN_VALIDATION_CODES: (.+)$', prompt, re.M)
        assert codes and set(codes[1].split(',')) == expected
        assert '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n|---|---|---|---|---|' in prompt
        assert source in prompt
        requested = json.loads(prompt.split('REQUESTED_MAIN_KPI_GUIDES_JSON:\n')[1])
        assert [item['row_num'] for item in requested] == ['٤٢', '57']
        raise PromptCaptured()

    sections = {'kpis': source}
    monkeypatch.setattr(app, 'generate_ai_content', provider)
    with pytest.raises(PromptCaptured):
        _run_structural_repair(app, sections, 'kpis', _contract_context())
    assert sections['kpis'] == source


def _cloud_residency_indicator(number=13):
    return [str(number), 'نسبة امتثال إقامة البيانات السحابية في المنطقة المعتمدة', 'KPI', '100%',
            '(عدد مجموعات البيانات السحابية المخزنة داخل المنطقة المعتمدة / '
            'إجمالي مجموعات البيانات السحابية المشمولة بالتقييم) × 100',
            'سجل إثبات إقامة البيانات السحابية وتقارير موقع التخزين', 'شهري', 'مالك أصول البيانات']


@pytest.mark.parametrize('alter', [
    '', 'database', 'unmatched_unit', 'controls_with_data_reference', 'misleading_second_count',
    'negative_numerator', 'selected_denominator', 'generic_register', 'generic_label', 'combined_measure',
    'uncounted_denominator', 'absent_register', 'extra_count', 'arbitrary_scale', 'policy_only',
])
def test_approved_cloud_residency_is_a_distinct_proven_measure_at_both_gates(alter):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    row = _cloud_residency_indicator()
    if alter == 'database':
        row[4] = row[4].replace('مجموعات البيانات', 'قواعد البيانات').replace(
            'المخزنة داخل المنطقة المعتمدة', 'المستضافة ضمن النطاق الجغرافي المعتمد')
    elif alter == 'unmatched_unit':
        row[4] = row[4].replace('إجمالي مجموعات البيانات', 'إجمالي قواعد البيانات')
    elif alter == 'controls_with_data_reference':
        row[4] = row[4].replace('عدد مجموعات البيانات', 'عدد ضوابط إقامة مجموعات البيانات')
    elif alter == 'misleading_second_count':
        row[4] = row[4].replace('عدد مجموعات البيانات', 'عدد المواقع التي أبلغت عن عدد مجموعات البيانات')
    elif alter == 'negative_numerator':
        row[4] = row[4].replace('المخزنة', 'غير المخزنة')
    elif alter == 'selected_denominator':
        row[4] = row[4].replace('المشمولة بالتقييم', 'المخزنة داخل المنطقة المعتمدة')
    elif alter == 'generic_register':
        row[5] = 'سجل أدلة الضوابط العامة'
    elif alter == 'generic_label':
        row[1] = 'نسبة امتثال الضوابط السحابية'
    elif alter == 'combined_measure':
        row[4] = row[4].replace('المخزنة', 'المشفرة المخزنة')
    elif alter == 'uncounted_denominator':
        row[4] = row[4].replace('إجمالي مجموعات البيانات', 'حالة مجموعات البيانات')
    elif alter == 'absent_register':
        row[5] = 'سجل إقامة البيانات غير متاح'
    elif alter == 'extra_count':
        row[4] = row[4].replace(' / ', ' + عدد المواقع السحابية / ')
    elif alter == 'arbitrary_scale':
        row[4] = row[4].replace('100', '20')
    elif alter == 'policy_only':
        row[5] = 'سياسة إقامة البيانات'

    main = _replace_compliance_rows([_control_indicator('ECC', 2), row])
    defects = provider_section_contract_defects('kpis', main)
    document_defects = check_duplicate_metric_labels(main, canonical_kpis=main)
    if alter in ('', 'database'):
        assert not defects and not document_defects
    else:
        assert 'kpi_duplicate_family:compliance' in defects
        assert 'duplicate_compliance' in document_defects


@pytest.mark.parametrize('label', [
    'نسبة امتثال توطين البيانات السحابية', 'نسبة توطين البيانات السحابية',
])
def test_same_residency_outcome_still_collides_across_wording_and_framework_codes(label):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    first, second = _cloud_residency_indicator(13), _cloud_residency_indicator(14)
    first[1] += ' وفق NCA ECC'
    second[1] = label
    second[3] = '98%'
    second[4] = second[4].replace(' / ', ' ÷ ')
    second[5] += ' وفق NCA CCC'
    second[7] = 'مالك المتابعة'
    main = _replace_compliance_rows([_control_indicator('ECC', 2), first, second])
    assert 'kpi_duplicate_family:compliance' in provider_section_contract_defects('kpis', main)
    assert 'duplicate_compliance' in check_duplicate_metric_labels(main, canonical_kpis=main)


def test_fourteen_source_kpis_with_residency_need_only_four_guide_batches(structural_application):
    main, _, _ = _fourteen_measured_rows()
    old = next(line for line in main.splitlines() if line.startswith('| 13 |'))
    main = main.replace(old, '| ' + ' | '.join(_cloud_residency_indicator()) + ' |')
    source_example = _guide_blocks(_structural_sections()['kpis'])['1']
    example_steps = source_example.split('\n', 1)[1].split('**الصيغة:**', 1)[0]
    batches = []

    def provider(*, kpi_guide_request):
        pending = kpi_guide_request['pending']
        batches.append(list(pending))
        guides = []
        for number, (row, existing) in pending.items():
            assert existing is None
            steps = example_steps.replace('1-', f'{number}-')
            guides.append(f"#### دليل تقييم المؤشر رقم {number}: {row['indicator']}\n"
                          f"{steps}**الصيغة:** {row['formula']}")
        return '\n\n'.join(guides)

    result = structural_application._pr146_structural_kpi_candidate(main, 'ar', provider)
    assert [len(batch) for batch in batches] == [4, 4, 4, 2]
    assert {number for batch in batches for number in batch} == {str(n) for n in range(1, 15)}
    assert result.startswith(main)
    assert len(accepted_guide_tables(result, 'ar')) == 14
    assert structural_application._pr146_kpi_guides_complete(result, 'ar')



@pytest.mark.parametrize('location,qualifier,evidence,accepted', [
    ('داخل المنطقة الجغرافية المعتمدة', 'في المنطقة المعتمدة', 'سجل مواقع تخزين البيانات', True),
    ('داخل المملكة العربية السعودية', 'داخل المملكة العربية السعودية', 'سجل إقامة البيانات', True),
    ('داخل المملكة العربية السعودية', '', 'سجل مواقع التخزين داخل المملكة العربية السعودية', True),
    ('داخل المملكة العربية السعودية', 'في المنطقة المعتمدة', 'سجل إقامة البيانات', False),
    ('داخل المملكة العربية السعودية', 'داخل دولة أخرى', 'سجل إقامة البيانات داخل المملكة العربية السعودية', False),
    ('داخل المملكة العربية السعودية', 'داخل المملكة العربية السعودية', 'سجل إقامة البيانات داخل دولة أخرى', False),
    ('داخل المملكة العربية السعودية', 'داخل المملكة العربية السعودية',
     'سجل إقامة البيانات في دولة أخرى للمقارنة مع المملكة العربية السعودية', False),
])
def test_residency_location_comes_from_the_source_row(location, qualifier, evidence, accepted):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects

    row = _cloud_residency_indicator()
    row[1] = 'نسبة امتثال إقامة البيانات السحابية ' + qualifier
    row[4] = row[4].replace('داخل المنطقة المعتمدة', location)
    row[5] = evidence
    main = _replace_compliance_rows([_control_indicator('ECC', 2), row])
    provider_codes = provider_section_contract_defects('kpis', main)
    document_codes = check_duplicate_metric_labels(main, canonical_kpis=main)
    assert ('kpi_duplicate_family:compliance' not in provider_codes) == accepted
    assert ('duplicate_compliance' not in document_codes) == accepted


def _service_matrix_kpi(number=13):
    return [str(number), 'نسبة امتثال الخدمات السحابية لمتطلبات المسؤولية المشتركة', 'KPI', '95%',
            '(عدد الخدمات السحابية التي اعتُمدت لها مصفوفة المسؤولية المشتركة / إجمالي الخدمات السحابية) × 100',
            'سجل مصفوفات المسؤولية المشتركة للخدمات السحابية', 'شهري', 'مالك السحابة']


@pytest.mark.parametrize('case,accepted', [
    ('framework_list', True), ('literal_pipe', True), ('localized_type', True),
    ('generic_label_with_control_evidence', True), ('service_register', True),
    ('scope_overlap', False), ('control_reference_only', False), ('generic_label_unrelated_register', False),
    ('generic_label_control_reference_only', False), ('second_arithmetic_slash', False),
    ('service_reference_only', False), ('service_register_missing', False),
    ('service_subpopulation', False), ('wrong_service_property', False),
    ('service_register_only', False), ('combined_service_title', False),
    ('same_service_measure_twice', False),
])
def test_original_numeric_populations_and_bound_cells_drive_both_duplicate_checks(case, accepted):
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels

    control, other = _control_indicator('ECC/DCC/CCC', 2), _cloud_residency_indicator(13)
    if case == 'literal_pipe':
        control[1] += r' \| إطار مرجعي'
    if case == 'localized_type':
        control[2] = 'مؤشر أداء'
        other[2] = 'مؤشر مخاطر'
    if case.startswith('generic_label'):
        control[1] = 'نسبة الامتثال لمتطلبات الأمن السيبراني'
        control[4] = '(عدد الضوابط المطبقة / إجمالي الضوابط المنطبقة) × 100'
        if case == 'generic_label_unrelated_register':
            control[5] = 'سجل متابعة المشاريع للفترة'
        if case == 'generic_label_control_reference_only':
            control[4] = control[4].replace('عدد الضوابط', 'عدد الخدمات المرتبطة بسجل الضوابط')
    if case == 'control_reference_only':
        control[4] = control[4].replace('عدد ضوابط', 'عدد الحسابات التي تحقق ضوابط')
    if case == 'scope_overlap':
        other = _control_indicator('DCC', 13)
    if case == 'second_arithmetic_slash':
        control[4] = control[4].replace(') ×', ' / عدد الفترات) ×')
    if 'service' in case:
        other = _service_matrix_kpi()
        if case == 'service_reference_only':
            other[4] = other[4].replace('عدد الخدمات', 'عدد الضوابط المرتبطة بسجل الخدمات')
        if case == 'service_register_missing':
            other[5] = 'سجل جرد الخدمات السحابية'
        if case == 'service_subpopulation':
            other[4] = other[4].replace(') ×', ' التي لديها مصفوفة معتمدة) ×')
        if case == 'wrong_service_property':
            other[4] = other[4].replace('اعتُمدت لها', 'لم تعتمد لها')
        if case == 'service_register_only':
            other[4] = control[4]
        if case == 'combined_service_title':
            other[1] += ' والتشفير'
    rows = [control, other]
    if case == 'same_service_measure_twice':
        another = _service_matrix_kpi(14)
        another[1] = 'نسبة التزام الخدمات السحابية بمتطلبات المسؤولية المشتركة'
        another[4] = another[4].replace(' / ', ' ÷ ')
        another[5] += ' للفترة الحالية'
        rows.append(another)
    main = _replace_compliance_rows(rows)
    provider = provider_section_contract_defects('kpis', main)
    document = check_duplicate_metric_labels(main, canonical_kpis=main)
    assert ('kpi_duplicate_family:compliance' not in provider) == accepted
    assert ('duplicate_compliance' not in document) == accepted


def test_native_mixed_formula_uses_named_typed_column_with_escaped_pipe_and_reordered_fields():
    from release_engine_v3.document_quality_spec import check_mixed_metric_formulas
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables, _provider_table_cells
    from release_engine_v3.rel32_table_schema_binding import schema_header_labels
    column_order = (0, 3, 5, 1, 4, 6, 2, 7)
    header = schema_header_labels('kpi_main', lang='ar')
    row = ['1', r'مؤشر DLP \| الحماية', 'مؤشر أداء', '95%', 'عدد مفاتيح التشفير ÷ إجمالي المفاتيح',
           'سجل القياس', 'شهري', 'مسؤول الأمن']
    def render(values):
        return '| ' + ' | '.join(values[i] for i in column_order) + ' |'
    main = '\n'.join([render(header), '|---|---|---|---|---|---|---|---|', render(row)])
    _, bound, errors = _canonicalize_provider_tables(main, 'kpi_main', lang='ar')
    assert not errors and bound[0][1]['indicator'] == _provider_table_cells('| ' + row[1] + ' |')[0]
    assert check_mixed_metric_formulas(main, canonical_kpis=main) == ['dlp_encryption_formula_mix']


def test_twelve_original_typed_rows_keep_the_complete_guide_and_only_request_eleven(structural_application):
    app = structural_application
    controls = _control_indicator('ECC/DCC/CCC', 2)
    controls[2] = 'مؤشر أداء'
    controls[1] += r' \| النطاق المجمع'
    # Substitute the service measure in the existing twelfth slot to keep 12 rows.
    main = _replace_compliance_rows([controls, _service_matrix_kpi(12)])
    lines = main.splitlines()
    lines.pop(next(i for i, line in enumerate(lines) if line.startswith('| 12 |')))
    main = '\n'.join(lines)
    original = _guide_blocks(_structural_sections()['kpis'])['1']
    steps = original.split('\n', 1)[1].split('**الصيغة:**', 1)[0]
    source = main + '\n\n### أدلة تقييم مؤشرات الأداء\n\n' + original
    requests = []
    def provider(*, kpi_guide_request):
        batch = kpi_guide_request['pending']
        requests.append(list(batch))
        guides = []
        for number, (row, existing) in batch.items():
            assert existing is None
            guides.append(f"#### دليل تقييم المؤشر رقم {number}: {row['indicator']}\n"
                          + steps.replace('1-', f'{number}-') + f"**الصيغة:** {row['formula']}")
        return '\n\n'.join(guides)

    result = app._pr146_structural_kpi_candidate(source, 'ar', provider)
    assert result.startswith(source)
    assert sorted(int(key) for batch in requests for key in batch) == list(range(2, 13))
    assert [len(batch) for batch in requests] == [4, 4, 3]
    assert app._pr146_kpi_guides_complete(result, 'ar')


@pytest.mark.parametrize('suffix,accepted', [
    (' (NCA CCC)', True), (' NCA CCC', True), (' CCC', True),
    (' وفق (NCA ECC/DCC/CCC)', True), (' وفقًا NCA CCC', True),
    (' (NCA DCC، NCA CCC)', True), (' (NCA CCC ثانية)', False),
    (' والتشفير (NCA CCC)', False), (' (NCA CCC) والتشفير', False),
    (' (NCA CCC/DATA)', False), (' (NCA-CCC', False), (' (CCC/DCC', False),
])
def test_only_trailing_recognized_nca_references_qualify_the_proven_cloud_service_label(suffix, accepted):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    row = _service_matrix_kpi()
    row[1] += suffix
    main = _replace_compliance_rows([_control_indicator('ECC/DCC/CCC', 2), row])
    assert ('kpi_duplicate_family:compliance' not in provider_section_contract_defects('kpis', main)) == accepted
    assert ('duplicate_compliance' not in check_duplicate_metric_labels(main, canonical_kpis=main)) == accepted


@pytest.mark.parametrize('change', ['same_measure', 'missing_register', 'filtered_denominator', 'combined_formula'])
def test_official_label_reference_never_establishes_or_separates_a_measure(change):
    from release_engine_v3.document_quality_spec import check_duplicate_metric_labels
    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
    row = _service_matrix_kpi()
    row[1] += ' (NCA ECC)'
    rows = [_control_indicator('ECC/DCC/CCC', 2), row]
    if change == 'same_measure':
        other = _service_matrix_kpi(14)
        other[1] += ' (NCA CCC)'
        other[4] = other[4].replace(' / ', ' ÷ ')
        rows.append(other)
    elif change == 'missing_register':
        row[5] = 'سجل جرد الخدمات السحابية (NCA ECC)'
    elif change == 'filtered_denominator':
        row[4] = row[4].replace(') ×', ' المعتمدة) ×')
    elif change == 'combined_formula':
        row[4] = row[4].replace(' / ', ' + عدد الخدمات المشفرة / ')
    main = _replace_compliance_rows(rows)
    assert 'kpi_duplicate_family:compliance' in provider_section_contract_defects('kpis', main)
    assert 'duplicate_compliance' in check_duplicate_metric_labels(main, canonical_kpis=main)


@pytest.mark.parametrize('cloud_formula, duplicate', [
    ('عدد حسابات المستأجر السحابي ذات MFA / إجمالي حسابات المستأجر السحابي', False),
    ('عدد حسابات المستأجر السحابي ذات MFA / إجمالي الحسابات ذات الامتيازات', True),
    ('عدد حسابات المستأجر السحابي ذات MFA / إجمالي حسابات المستأجر السحابي وداخل مقر الجهة', True),
    ('عدد الحسابات ذات MFA / إجمالي حسابات المستأجر السحابي', True),
])
def test_iam_metrics_need_disjoint_measured_populations(cloud_formula, duplicate):
    from release_engine.kpi_model import _duplicate_kpi_families_from_rows
    rows = [
        ['2', 'نسبة مراجعة MFA للحسابات داخل مقر الجهة', '95%',
         'عدد الحسابات ذات MFA داخل مقر الجهة / إجمالي الحسابات داخل مقر الجهة',
         'سجل الحسابات', 'شهري', 'مالك الهوية'],
        ['8', 'نسبة تطبيق MFA للمستأجر السحابي', '100%', cloud_formula,
         'سجل الحسابات السحابية', 'شهري', 'مالك الهوية'],
    ]
    assert ('iam_mfa_pam' in _duplicate_kpi_families_from_rows(rows)[0]) is duplicate


@pytest.mark.parametrize('conflict', [None, 'third_batch_title', 'third_batch_formula'])
def test_blank_guide_source_uses_id_only_batches_without_repeating_names(
        structural_application, monkeypatch, conflict):
    app = structural_application
    full = _structural_sections()['kpis']
    source = full.split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
    blocks = _guide_blocks(full)
    requests = []

    def provider(prompt, **kwargs):
        assert '#### دليل تقييم المؤشر رقم N\n' in prompt
        rows = json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])
        requests.append([row['row_num'] for row in rows])
        reply = []
        for row in rows:
            key = row['row_num']
            _, body = blocks[key].split('\n', 1)
            label = '：' if int(key) % 2 == 0 else ''
            if conflict == 'third_batch_title' and key == '9':
                label = ': تسمية تخص مؤشراً آخر'
            if conflict == 'third_batch_formula' and key == '9':
                body = body.replace(row['formula'], 'عدد غير مطابق', 1)
            localized = key.translate(str.maketrans('0123456789', '٠١٢٣٤٥٦٧٨٩'))
            reply.append(f'#### دليل تقييم المؤشر رقم {localized}{label}\n' + body)
        return '\n\n'.join(reply)

    monkeypatch.setattr(app, 'generate_ai_content', provider)
    sections = {'kpis': source}
    if conflict:
        reason = ('kpi_guide_name_mismatch' if conflict == 'third_batch_title'
                  else 'kpi_guide_content_or_formula_invalid')
        with pytest.raises(app.RepairError, match=reason):
            _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections == {'kpis': source}
    else:
        assert _run_structural_repair(app, sections, 'kpis', _contract_context())
        assert sections['kpis'].startswith(source)
        assert _guide_blocks(sections['kpis']) == blocks
        assert len(accepted_guide_tables(sections['kpis'], 'ar')) == 12
    assert requests == [list(map(str, range(n, n+4))) for n in (1, 5, 9)]
