"""A strategy keeps what was written for the organisation, in every domain."""
import os

import pytest

os.environ.setdefault('ADMIN_PASSWORD', 'test')
os.environ.setdefault('SECRET_KEY', 'x' * 40)

import app as A  # noqa: E402
from release_engine_v3.rel32_compiler import (  # noqa: E402
    compile_canonical_strategy_document as compile_doc)
from release_engine_v3.strategy_prompt_rules import must_haves  # noqa: E402

CASES = {
    'ai': ('SDAIA AI Ethics Principles',
           ['غياب سجل للنماذج المستخدمة في الأشعة', 'ضعف الرقابة على مورد النموذج الخارجي']),
    'data': ('PDPL (Personal Data Protection Law)',
             ['تعدد مصادر بيانات المرضى بين الفروع', 'غياب مالكين لبيانات العيادات']),
    'dt': ('DGA Digital Transformation Standards',
           ['حجز المواعيد يتم ورقياً في الفروع', 'أنظمة المختبر غير متكاملة مع الملف الطبي']),
    'global': ('ISO 22301 (Business Continuity)',
               ['عدم انتظام التدقيق الداخلي في الفروع', 'ضعف متابعة الإجراءات التصحيحية']),
    'erm': ('ISO 31000 (Risk Management)',
            ['اعتماد على مورد واحد للأدوية', 'غياب سجل موحد للمخاطر']),
    'cyber': ('NCA ECC (Essential Cybersecurity Controls)',
              ['حسابات مشتركة في محطات التمريض', 'أجهزة طبية بأنظمة منتهية الدعم']),
}


def gaps_text(names):
    out = ('## 4. تحليل الفجوات\n\n| # | الفجوة | الوصف | الأولوية | الحالة |\n'
           '|---|---|---|---|---|\n')
    for i, n in enumerate(names, 1):
        out += f'| {i} | {n} | أثر مباشر على سلامة المرضى | عالية | مفتوحة |\n'
    for i, n in enumerate(names, 1):
        out += (f'\n#### دليل تنفيذ الفجوة رقم {i}: {n}\n\n'
                '| الخطوة | الإجراء | المسؤول | المخرج |\n|---|---|---|---|\n'
                f'| 1 | حصر الحالات المتعلقة بموضوع {n} | مدير الوحدة | تقرير حصر |\n'
                f'| 2 | اعتماد إجراء يعالج {n} | مدير الجودة | إجراء معتمد |\n')
    return out


def compiled(code, names, fw):
    return compile_doc({'gaps': gaps_text(names)}, {
        'lang': 'ar', 'domain': code, 'selected_frameworks': fw})


@pytest.mark.parametrize('code', sorted(CASES))
def test_own_gaps_lead_every_section(code):
    fw, names = CASES[code]
    result = compiled(code, names, [fw])
    s = result.legacy_sections
    for name in names:
        assert name in s['gaps'].split('####')[0]
        assert name in s['pillars'], (code, name)
    assert any(f'«{n}»' in s['vision'] for n in names)
    assert any(f'«{n}»' in s['confidence'] for n in names)
    assert result.passed, result.blocking_errors


@pytest.mark.parametrize('code', sorted(set(CASES) - {'cyber'}))
def test_an_objective_names_the_selected_framework(code):
    fw, names = CASES[code]
    s = compiled(code, names, [fw]).legacy_sections
    rows = [r for r in s['vision'].split('\n') if r.startswith('| ') and 'الهدف' not in r]
    assert any(fw.split(' (')[0].split()[0] in r for r in rows)
    assert len(rows) <= 8


def test_a_selection_given_as_text_is_not_read_letter_by_letter():
    s = compiled('ai', CASES['ai'][1], 'SDAIA AI Ethics Principles').legacy_sections
    assert 'S / D' not in s['vision'] and 'S، D' not in s['vision']


def test_the_drafting_notice_is_not_the_vision():
    s = compile_doc({'gaps': gaps_text(CASES['ai'][1]),
                     'vision': '> 🟡 **مسودة أولية — قيد المراجعة**\n> ' + 'كلمة طويلة ' * 20},
                    {'lang': 'ar', 'domain': 'ai'}).legacy_sections
    assert 'مسودة أولية' not in s['vision']


@pytest.mark.parametrize('line,key', [
    ('## 3. تحليل الفجوات', 'gaps'), ('## 4. خارطة الطريق التنفيذية', 'roadmap'),
    ('## 5. مؤشرات الأداء الرئيسية', 'kpis'), ('## 6. تقييم الجاهزية والمخاطر', 'confidence'),
    ('## 3. البيئة التنظيمية والتهديدات', 'environment'), ('## 2. Strategic Pillars', 'pillars'),
    ('### الرؤية', None), ('## 9. ملاحق', None)])
def test_a_section_is_known_by_its_heading_not_its_number(line, key):
    assert A._section_of_heading(line) == key


def test_the_models_own_gap_guides_are_kept():
    text = gaps_text(CASES['ai'][1]).replace('| 2 | اعتماد', '| 3 | قياس الالتزام | المدقق | تقرير |\n| 2 | اعتماد')
    rest, guides = A._take_gap_guides(text)
    assert set(guides) == {'1', '2'} and 'دليل تنفيذ' not in rest
    copy = text.replace(CASES['ai'][1][1], CASES['ai'][1][0])
    assert set(A._take_gap_guides(copy)[1]) == {'1'}


def test_the_prompt_asks_for_what_the_gates_check():
    topics = A._selected_framework_topics(['SDAIA AI Ethics Principles'])
    ar, en = must_haves('ar', topics), must_haves('en', topics, True)
    assert 'مراقبة النماذج' in ar and 'ستة أهداف' in ar
    assert 'establishing the specialised unit' in en


def test_a_table_under_a_repeated_heading_keeps_its_header():
    sec = {'vision': '## 1. الرؤية والأهداف الاستراتيجية\n\nنص الرؤية.\n\n'
                     '## 1. الأهداف الاستراتيجية\n\n| # | الهدف الاستراتيجي | المؤشر المستهدف | المبرر | الإطار الزمني |\n'
                     '|---|---|---|---|---|\n| 1 | هدف واضح | 90% | سبب واضح | 12 شهراً |\n'}
    A.collapse_inline_duplicate_family_blocks(sec, 'ar')
    assert A.count_valid_objective_rows(sec['vision']) == 1
