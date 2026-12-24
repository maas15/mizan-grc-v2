"""A saved English strategy whose KPI table has the old six-column header
over typed rows exports with its KPIs (staging strategy #24)."""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

import professional_strategy_render as psr

KPIS = (
    '## 6. Key Performance Indicators\n\n'
    '| # | KPI Description | Target Value | Calculation Formula | '
    'Justification | Timeframe |\n|---|---|---|---|---|---|\n'
    '| 1 | AI Model Inventory Compliance Rate | KPI | ≥ 95% | (Number of '
    'registered AI models / Total deployed AI models) × 100 | AI Model '
    'Registry <!-- trace:section=kpis;src=bank_fallback;key=row_1 --> |\n'
    '| 2 | Bias Detection Rate Across Production Models | KRI | ≤ 5% biased '
    'outputs | (Number of model outputs flagged for bias / Total model '
    'outputs evaluated) × 100 | Bias Testing Platform |\n')


def _main():
    tables = psr.split_kpi_tables(KPIS, 'en', domain='Artificial Intelligence')
    return [t for t in tables if t['schema'] == 'kpi_main'][0]['rows']


def test_typed_rows_under_untyped_header_are_read_by_their_layout():
    r1, r2 = _main()
    assert r1[2] == 'KPI' and r1[3] == '≥ 95%'
    assert r1[4].startswith('(Number of registered AI models')
    assert r2[2] == 'KRI' and r2[3].startswith('≤ 5%')


def test_trace_comment_is_not_part_of_the_cell():
    assert _main()[0][5] == 'AI Model Registry'


def test_untyped_rows_keep_the_header_mapping():
    legacy = (
        '| # | KPI Description | Target Value | Calculation Formula | '
        'Justification | Timeframe |\n|---|---|---|---|---|---|\n'
        '| 1 | Model Explainability Coverage | ≥ 90% | (Documented models / '
        'Active models) × 100 | Transparency duty | 12 months |\n')
    rows = [t for t in psr.split_kpi_tables(
        legacy, 'en', domain='Artificial Intelligence')
        if t['schema'] == 'kpi_main'][0]['rows']
    assert rows[0][3] == '≥ 90%'


def test_empty_row_model_does_not_empty_the_section():
    import app
    import cyber_post_board_ready_prcy89 as cy
    sections = {'kpis': KPIS}
    out, diag = cy.canonicalize_kpi_final_row_model(app, sections, 'en')
    if diag.get('action_taken') == 'no_rows_parsed_section_kept':
        assert out['kpis'] == KPIS
    else:
        assert 'AI Model Inventory Compliance Rate' in out['kpis']


def test_english_frequency_words():
    from release_engine_v3.export_presentation import english_frequency
    blk = {'tables': [{'schema': 'kpi_main', 'rows': [
        ['1', 'a', 'KPI', '≥ 95%', 'x / y × 100', 's', 'ربع سنوي', 'o'],
        ['2', 'b', 'KPI', '≥ 95%', 'x / y × 100', 's', 'شهري', 'o'],
        ['3', 'c', 'KPI', '≥ 95%', 'x / y × 100', 's', 'Weekly', 'o']]}]}
    rows = english_frequency(blk)['tables'][0]['rows']
    assert [r[6] for r in rows] == ['Quarterly', 'Monthly', 'Weekly']
