"""PR146 live regressions at raw Markdown -> History HTML and review UI boundaries.

Install the test-only parser with ``npm ci --prefix tests/ui``. The Node harness
executes shipped main.js (including its real Marked patch) and viewDocument.
"""
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from professional_strategy_render import parse_markdown_tables
from release_engine.kpi_model import _sync_kpi_formula_appendix
from release_engine_v3.rel32_preview_table_dom import join_detached_table_body

HARNESS = Path(__file__).parent / 'ui' / 'preview_review_scenarios.cjs'
UI_CASES = (
    'draft_denial', 'reviewed_not_publishable', 'final_action_and_failure',
    'authoritative_state', 'invalid_review', 'safe_findings', 'restored_state',
    'gate_network_error', 'structural_findings', 'allowed_export', 'generic_review',
)


def _browser_case(scenario, payload=None):
    node = shutil.which('node')
    assert node, 'Node.js is required for browser behavior regressions'
    proc = subprocess.run(
        [node, str(HARNESS), scenario], capture_output=True, text=True, timeout=20,
        input=json.dumps(payload, ensure_ascii=False) if payload is not None else None,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return json.loads(proc.stdout) if payload is not None else None


@pytest.mark.parametrize('scenario', UI_CASES)
def test_review_export_browser_behavior(scenario):
    _browser_case(scenario)


class TableDOM(HTMLParser):
    def __init__(self, html):
        super().__init__(convert_charrefs=True)
        self.tables, self.paragraphs = [], []
        self.table = self.row = self.cell = self.paragraph = None
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            self.table = {'headers': [], 'rows': []}
        elif tag == 'tr' and self.table is not None:
            self.row = []
        elif tag in ('th', 'td') and self.row is not None:
            self.cell = []
        elif tag == 'p':
            self.paragraph = []

    def handle_endtag(self, tag):
        if tag in ('th', 'td') and self.cell is not None:
            self.row.append(''.join(self.cell).strip())
            if tag == 'th':
                self.table['headers'] = self.row
            self.cell = None
        elif tag == 'tr' and self.row is not None:
            if self.row is not self.table['headers']:
                self.table['rows'].append(self.row)
            self.row = None
        elif tag == 'table' and self.table is not None:
            self.tables.append(self.table)
            self.table = None
        elif tag == 'p' and self.paragraph is not None:
            self.paragraphs.append(''.join(self.paragraph))
            self.paragraph = None

    def handle_data(self, data):
        if self.cell is not None:
            self.cell.append(data)
        if self.paragraph is not None:
            self.paragraph.append(data)


def _formula_fixture(language='ar', detached=True):
    headers = (['#', 'المؤشر', 'صيغة الاحتساب', 'مصدر البيانات'] if language == 'ar'
               else ['#', 'Indicator', 'Calculation Formula', 'Data Source'])
    rows = [
        ['1', 'MTTD', 'مجموع أزمنة الكشف ÷ عدد الحوادث', 'SIEM / SOC'],
        ['2', 'CCC — Shared responsibility', 'Evidence items accepted / total × 100', 'Approved responsibility matrix'],
    ]
    md = '### صيغة الاحتساب\n\n| ' + ' | '.join(headers) + ' |\n|---|---|---|---|\n'
    if detached:
        md += '\n'
    md += '\n'.join('| ' + ' | '.join(row) + ' |' for row in rows)
    return md + '\n', headers, rows


@pytest.mark.parametrize('language', ['ar', 'en'])
def test_history_renders_legacy_formula_rows_without_mutating_cells(language):
    markdown, headers, rows = _formula_fixture(language)
    rendered = _browser_case('preview_history', {'markdown': markdown, 'language': language})
    dom = TableDOM(rendered['html'])
    formula = next(t for t in dom.tables if t['headers'] == headers)
    assert formula['rows'] == rows
    assert not any(p.lstrip().startswith('|') for p in dom.paragraphs)
    assert rendered['normalized'] == rendered['secondPass']
    assert rendered['joined'] == join_detached_table_body(markdown)
    assert '|---|---|---|---|\n\n| 1' in markdown, 'Saved input is unchanged'


def test_new_formula_markdown_is_one_table_before_any_preview_repair():
    source = (
        '## مؤشرات الأداء\n\n'
        '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |\n'
        '|---|---|---|---|---|---|---|---|\n'
        '| 1 | MTTD | KPI | < 4 ساعات | مجموع زمن الكشف / عدد الحوادث | SIEM / SOC | شهري | CISO |\n'
        '| 2 | CCC | KPI | ≥ 95% | أدلة مقبولة / إجمالي الأدلة × 100 | سجل السحابة | ربع سنوي | مالك السحابة |\n'
    )
    synced = _sync_kpi_formula_appendix(source, lang='ar')
    formula = synced.split('### صيغة الاحتساب', 1)[1]
    assert '|---|---|---|---|\n| 1' in formula
    assert '|---|---|---|---|\n\n|' not in formula
    assert len(parse_markdown_tables(formula)[0]) == 3
    rendered = _browser_case('preview_history', {'markdown': synced, 'language': 'ar'})
    dom = TableDOM(rendered['html'])
    assert len(dom.tables) == 2
    assert [len(t['rows']) for t in dom.tables] == [2, 2]
    assert [r[2:] for r in dom.tables[1]['rows']] == [
        ['مجموع زمن الكشف / عدد الحوادث', 'SIEM / SOC'],
        ['أدلة مقبولة / إجمالي الأدلة × 100', 'سجل السحابة'],
    ]


def test_saved_export_parser_preserves_formula_header_and_all_rows():
    markdown, headers, rows = _formula_fixture()
    tables = parse_markdown_tables(markdown)
    assert tables == [[headers, *rows]]


@pytest.mark.parametrize('markdown', [
    '```markdown\n| # | Formula |\n|---|---|\n\n| 1 | x / y |\n```\n',
    '| # | Formula |\n|---|---|\n\nA separate explanatory paragraph.\n\n| 1 | x / y |\n',
    '| # | Formula |\n|---|---|\n\n| Other | Table |\n|---|---|\n| 1 | x / y |\n',
    '| # | Formula |\n|---|---|\n\n| 1 | x / y | Different width |\n',
])
def test_table_normalization_does_not_join_ambiguous_content(markdown):
    assert join_detached_table_body(markdown) == markdown
    rendered = _browser_case('preview_history', {'markdown': markdown, 'language': 'en'})
    assert rendered['joined'] == markdown
