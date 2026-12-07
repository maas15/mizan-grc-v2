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
