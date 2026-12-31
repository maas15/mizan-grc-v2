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


NOTES = """PART 1
- Approval of the schedule: 3 Committee; 9 CDO -> CONFLICT
- Training {3 months; month 5} -> CONFLICT
PART 2
JSON
"""


def test_the_corrections_are_read_after_the_notes():
    n = line_of(POLICY, '| Approve')
    text, done = ag.corrected(POLICY, NOTES + answer(
        (n, '| Approve the retention schedule | C | C | A | R |')))
    assert done == [n]


def test_a_row_of_roles_with_a_dash_is_still_a_row_of_roles():
    row = '| مفاوضة المورد | A | R | — | C |'
    good = '| مفاوضة المورد | A | C | R | — |'
    assert ag.corrected(row, answer((1, good)))[1] == [1]
    for bad in ('| مفاوضة المورد | A | A | R | — |', '| إدارة العقد | A | C | R | — |',
                '| مفاوضة المورد | A | C | المدير | — |',
                '| مفاوضة المورد | A | R | R/C | C |'):
        assert ag.corrected(row, answer((1, bad)))[1] == []


def test_a_word_in_a_third_script_is_not_brought_in():
    line = '- يُراجَع الجدول كل سنة من لجنة حوكمة البيانات'
    assert ag.corrected(line, answer((1, line.replace('لجنة', 'лجنة'))))[1] == []


@pytest.mark.parametrize('lang', ['ar', 'en'])
def test_the_places_are_compared_before_anything_is_corrected(lang):
    """Asked for the corrections alone, the model named none of the three
    conflicts of a policy; with its notes first it named them all."""
    text = ag.prompt(POLICY, lang)
    notes, fixes = (text.index(x) for x in (
        ('الجزء 1', 'الجزء 2') if lang == 'ar' else ('PART 1', 'PART 2')))
    assert notes < fixes < text.index('"line"')


def test_the_model_is_not_told_to_begin_with_the_document(app_module, monkeypatch):
    seen = {}

    def provider(system, prompt, language='en'):
        seen['system'] = system
        return NOTES + '[{"line": 1, "new": "x"}]'
    monkeypatch.setattr(app_module, 'get_ai_provider', lambda *a: 'openai')
    monkeypatch.setattr(app_module, '_generate_openai', provider)
    monkeypatch.setattr(app_module, 'clean_ai_response', lambda x: 'cleaned')
    said = app_module.generate_ai_content('x', 'en', content_type='agreement')
    assert said.startswith('PART 1')
    assert 'OUTPUT DISCIPLINE' not in seen['system']
    assert 'MARKDOWN TABLE' not in seen['system']
    assert app_module.generate_ai_content('x', 'en', content_type='policy') == 'cleaned'
    assert 'OUTPUT DISCIPLINE' in seen['system']


def test_the_reading_asks_as_notes_and_not_as_a_document(app_module, monkeypatch):
    kinds = []

    def model(prompt, lang='en', *a, content_type=None, **k):
        kinds.append(content_type)
        return '[]'
    monkeypatch.setattr(app_module, 'generate_ai_content', model)
    app_module._agreeing(POLICY * 5, 'PDPL', 'en', 'policy')
    assert kinds == ['agreement']


def test_the_audit_file_asks_for_evidence_before_it_is_reviewed():
    from release_engine_v3.document_prompts import audit_prompt
    ar = audit_prompt('x', 'full', 'ISO 22000', 'ISO 22000', 'y', '', 'ar')
    en = audit_prompt('x', 'full', 'ISO 22000', 'ISO 22000', 'y', '', 'en')
    assert 'فتصل الأدلة قبل بدء مراجعة الوثائق' in ar and 'دون سطر لمجموع المدد' in ar
    assert 'the evidence is in before the document review begins' in en
