import json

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
