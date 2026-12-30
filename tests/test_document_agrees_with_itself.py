# -*- coding: utf-8 -*-
"""A finished document is read once more for what contradicts itself."""
import json
import os
import re

import pytest

from release_engine_v3 import agreement as ag

POLICY = '''# Retention Policy
## 4. Policy Statements
4.1.1 The retention schedule is approved by the Data Governance Committee. [PDPL]
- Disposal happens within 30 days of the end of the period.

## 5. Roles
| Activity | CDO | DPO | Committee | DMO |
|---|---|---|---|---|
| Approve the retention schedule | A | C | C | R |
| Keep the schedule | I | C | I | A/R |

## 7. Indicators
| # | Indicator | Target |
|---|---|---|
| 1 | Disposals completed within 60 days of the end of the period | 100% |'''


def line_of(text, part):
    return next(n for n, x in enumerate(text.split('\n'), 1) if part in x)


def answer(*pairs):
    return json.dumps([{'line': n, 'new': new} for n, new in pairs],
                      ensure_ascii=False)


def test_the_corrected_lines_replace_the_old_ones():
    n = line_of(POLICY, '| Approve')
    m = line_of(POLICY, '| 1 |')
    text, done = ag.corrected(POLICY, 'Here:\n```json\n' + answer(
        (n, '| Approve the retention schedule | C | C | A | R |'),
        (m, f'{m}: | 1 | Disposals completed within 30 days of the end of the period | 100% |')
    ) + '\n```')
    assert done == [n, m]
    assert '| Approve the retention schedule | C | C | A | R |' in text
    assert 'within 60 days' not in text
    assert len(text.split('\n')) == len(POLICY.split('\n'))


@pytest.mark.parametrize('part,new', [
    ('| Approve', '| Approve the retention schedule | A | C | A | R |'),   # two A
    ('| Approve', '| Approve the retention schedule | A | C | C |'),       # a cell gone
    ('| Approve', '| Approve the policy | A | C | C | R |'),               # another activity
    ('4.1.1', '4.1.2 The retention schedule is approved by the CDO. [PDPL]'),
    ('4.1.1', '4.1.1 The retention schedule is approved by the CDO under GDPR. [PDPL]'),
    ('- Disposal', '- Disposal happens within 45 days of the end of the period.'),
    ('- Disposal', '- Every steward trains their team once a year on this policy.'),
    ('| 1 |', '| 2 | Disposals completed within 30 days of the end of the period | 100% |'),
    ('| 1 |', '| 1 | Disposals completed within 30 days of the end of the period | |'),
    ('| # |', '| # | Indicator | Goal |'),
    ('## 5.', '## 5. Responsibilities'),
])
def test_anything_else_is_refused(part, new):
    text, done = ag.corrected(POLICY, answer((line_of(POLICY, part), new)))
    assert (text, done) == (POLICY, [])


@pytest.mark.parametrize('said', ['', '[]', 'no conflicts', None, '[{"line": 900, "new": "x"}]',
                                  '[{"line": 3}]', '{"line": "a", "new": "b"}'])
def test_an_answer_without_corrections_changes_nothing(said):
    assert ag.corrected(POLICY, said) == (POLICY, [])


def test_an_answer_that_was_cut_keeps_its_whole_items():
    n = line_of(POLICY, '- Disposal')
    m = line_of(POLICY, '| 1 |')
    whole = answer((m, '| 1 | Disposals completed within 30 days of the end of the period | 100% |'),
                   (n, '- Disposal happens within 60 days of the end of the period.'))
    text, done = ag.corrected(POLICY, whole[:-12])
    assert done == [m]


def test_a_gap_keeps_its_number_and_fixed_lines_stay():
    text = ('| 4 | تصميم طبقة التكامل — معالجة الفجوة 3 | مدير التحول | الأشهر 8-12 | وثيقة |\n'
            '| 5 | تنفيذ طبقة التكامل | مدير التحول | الأشهر 12-14 | تقرير |')
    good = '| 4 | تصميم طبقة التكامل — معالجة الفجوة 3 | مدير التحول | الأشهر 12-14 | وثيقة |'
    assert ag.corrected(text, answer((1, good)))[1] == [1]
    assert ag.corrected(text, answer((1, good)), fixed=[1])[1] == []
    assert ag.corrected(text, answer((1, good.replace('الفجوة 3', 'الفجوة 5'))))[1] == []


def test_sections_are_joined_and_parted_without_loss():
    sections = {'vision': 'a\nb', 'gaps': 'c\n\nd', 'roadmap': 'e', 'kpis': 'z'}
    keys = ('vision', 'gaps', 'roadmap')
    text, stay = ag.joined(sections, keys, ('vision',))
    assert stay == [1, 2]
    assert ag.parted(sections, keys, text) == sections
    assert ag.parted(sections, keys, text.replace('d', 'D'))['gaps'] == 'c\n\nD'


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_the_request_numbers_the_lines_and_names_no_standard(lang):
    text = ag.prompt(POLICY, lang)
    assert f"{line_of(POLICY, '| Approve')}: | Approve" in text
    assert not re.search(r'NCA|ISO|SAMA|SDAIA|DGA', text)


@pytest.fixture()
def app_module(monkeypatch):
    os.environ.setdefault('SECRET_KEY', 'x' * 40)
    import app
    return app


def test_each_document_is_read_again_and_a_failure_keeps_it(app_module, monkeypatch):
    long = POLICY + '\n' + '\n'.join(f'- Item {n} of the policy text.' for n in range(80))
    n = line_of(long, '| Approve')
    asked = []

    def model(prompt, lang='en', *a, **k):
        asked.append(prompt)
        return answer((n, '| Approve the retention schedule | C | C | A | R |'))
    monkeypatch.setattr(app_module, 'generate_ai_content', model)
    text = app_module._agreeing(long, 'PDPL', 'en', 'policy')
    assert '| C | C | A | R |' in text and len(asked) == 1

    def broken(*a, **k):
        raise RuntimeError('no provider')
    monkeypatch.setattr(app_module, 'generate_ai_content', broken)
    assert app_module._agreeing(long, 'PDPL', 'en', 'policy') == long


def test_every_way_of_writing_a_document_reads_it_again():
    src = open('app.py', encoding='utf8').read()
    for kind, times in (('policy', 2), ('risk', 2), ('audit', 2)):
        calls = re.findall(rf"= _agreeing\(\s*content, prompt, lang, '{kind}'", src)
        assert len(calls) == times, kind
    assert src.count('_agreeing_sections(') == 3    # its own line, strategy, board


def test_the_procedure_list_is_a_suggestion_without_a_minimum():
    from release_engine_v3.document_prompts import procedures_list_prompt
    for lang in ('ar', 'en'):
        text = procedures_list_prompt('NCA TCC', 'NCA TCC', 'X', lang)
        assert '15' not in text and '35' in text
    page = open('templates/domain.html', encoding='utf8').read()
    assert 'Mandatory Procedures' not in page and 'الإلزامية' not in page


def test_a_reference_is_written_as_the_files_print_it(app_module):
    """The Word and PDF files drop square brackets, and the reference ran into
    the sentence before it."""
    from release_engine_v3.document_prompts import policy_prompt
    assert 'round parentheses' in policy_prompt('P', 'PDPL', 'PDPL', 'X', 'en')
    assert 'هلاليين' in policy_prompt('P', 'PDPL', 'PDPL', 'X', 'ar')
    clause = 'Data is kept as long as needed. (PDPL — Purpose)'
    assert app_module._prepare_final_render_text(clause, 'en') == clause
