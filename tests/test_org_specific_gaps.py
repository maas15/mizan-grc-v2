"""Two different organisations get two different gap analyses.

The compiler wrote the gap table from the catalogue, so a bank and a hospital
received the same ten gaps whatever they entered.
"""
import os
import re

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

from release_engine.rel31_acceptance_checks import (
    check_kpi_dlp_incident_as_percentage,
)
from release_engine_v3 import generated_gaps as gg
from release_engine_v3.rel32_compiler import (
    compile_canonical_strategy_document,
)
from release_engine_v3.strategy_task_rows import gap_tasks


def gaps(rows):
    t='## تحليل الفجوات\n\n| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n'
    for i,(n,d,p,_) in enumerate(rows,1): t+=f'| {i} | {n} | {d} | {p} | لم يبدأ |\n'
    for i,(n,d,p,st) in enumerate(rows,1):
        if st:
            t+=f'\n#### دليل تنفيذ الفجوة رقم {i}: {n}\n\n| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n'
            for k,(a,o,tm,out) in enumerate(st,1): t+=f'| {k} | {a} | {o} | {tm} | {out} |\n'
    return t
BANK=gaps([('ضعف حماية بوابة المدفوعات الإلكترونية','لا توجد حماية مخصصة لواجهات الدفع رغم ارتفاع محاولات الاحتيال','حرجة',[('حصر واجهات الدفع وتقييم مخاطرها','مدير قنوات الدفع','شهر 1-2','سجل واجهات الدفع'),('تطبيق جدار حماية التطبيقات على البوابة','مدير أمن التطبيقات','شهر 3-5','حماية مفعلة')]),
('غياب إدارة الهويات المميزة في فروع البنك','حسابات مدراء مشتركة بين 40 فرعاً دون مراجعة','عالية',[('إيقاف الحسابات المشتركة','مدير الهويات','شهر 1-3','حسابات فردية')]),
('عدم عزل شبكة أجهزة الصراف الآلي','أجهزة الصراف على شبكة الفروع نفسها','عالية',[('تصميم شبكة معزولة للصرافات','مدير الشبكات','شهر 2-4','شبكة معزولة'),('نقل الأجهزة على مراحل','مدير الشبكات','شهر 5-8','تقرير النقل')]),
('ضعف مراقبة الاحتيال اللحظي على العمليات','الكشف يدوي وبعد يوم من العملية','متوسطة',[('تفعيل قواعد كشف لحظية','مدير مكافحة الاحتيال','شهر 4-7','قواعد مفعلة')]),('غياب مراجعة أمنية لتطبيق الهاتف المصرفي','يُنشر التطبيق دون اختبار اختراق','متوسطة',[('إدراج اختبار الاختراق قبل كل إصدار','مدير أمن التطبيقات','شهر 3-6','تقارير اختبار')])])
HOSP=gaps([('أجهزة طبية متصلة بلا تصحيحات أمنية','أنظمة تشغيل منتهية الدعم في أجهزة الأشعة والعناية','حرجة',[('حصر الأجهزة الطبية المتصلة','مدير الهندسة الطبية','شهر 1-2','سجل الأجهزة'),('عزل الأجهزة غير القابلة للتحديث','مدير الشبكات','شهر 3-4','شبكة معزولة')]),
('غياب خطة تشغيل يدوية عند توقف نظام الملف الصحي','يتوقف الطوارئ عند تعطل النظام','حرجة',[('إعداد إجراءات العمل اليدوي للطوارئ','مدير استمرارية الأعمال','شهر 1-3','إجراءات معتمدة')]),
('ضعف حماية البيانات الصحية للمرضى لدى الموردين','مشاركة ملفات المرضى مع مختبرات دون ضوابط','عالية',[('مراجعة عقود المختبرات','مدير حماية البيانات','شهر 2-4','ملاحق تعاقدية')]),('غياب الفصل بين شبكة الزوار والشبكة السريرية','شبكة واحدة للزوار والأقسام','عالية',[('فصل الشبكتين','مدير الشبكات','شهر 2-5','شبكتان منفصلتان')]),('ضعف وعي الطواقم الطبية بالتصيد','لا يوجد تدريب يراعي نوبات العمل','متوسطة',[('تدريب قصير حسب النوبات','مدير التوعية','شهر 3-6','سجل الحضور')])])


def _compile(sections, domain='cyber'):
    r = compile_canonical_strategy_document(sections, {
        'domain': domain, 'lang': 'ar', 'document_type': 'strategy',
        'selected_frameworks': ['NCA ECC']})
    return r


def _names(sections, domain='cyber'):
    return [t['title'] for t in gap_tasks(
        _compile(sections, domain).legacy_sections['gaps'])]


def test_two_organisations_get_their_own_gaps_first():
    bank, hosp = _names({'gaps': BANK}), _names({'gaps': HOSP})
    assert bank[:5] == [
        'ضعف حماية بوابة المدفوعات الإلكترونية',
        'غياب إدارة الهويات المميزة في فروع البنك',
        'عدم عزل شبكة أجهزة الصراف الآلي',
        'ضعف مراقبة الاحتيال اللحظي على العمليات',
        'غياب مراجعة أمنية لتطبيق الهاتف المصرفي']
    assert not set(bank[:5]) & set(hosp)
    assert hosp[0] == 'أجهزة طبية متصلة بلا تصحيحات أمنية'


def test_catalogue_fills_only_the_uncovered_families():
    bank = _names({'gaps': BANK})
    assert 'ضعف إدارة الهوية والوصول IAM/PAM/MFA' not in bank
    assert 'غياب مركز العمليات الأمنية SOC ومنصة SIEM' in bank
    hosp = _names({'gaps': HOSP})
    assert not [n for n in hosp if 'إدارة الثغرات' in n]


def test_guides_keep_the_organisations_steps():
    text = _compile({'gaps': BANK}).legacy_sections['gaps']
    guide = text.split('#### ')[1]
    assert 'ضعف حماية بوابة المدفوعات' in guide
    assert 'مدير قنوات الدفع' in guide
    assert guide.count('| 2 |') == 1


def test_compiling_again_changes_nothing_and_passes_the_gates():
    for g in (BANK, HOSP):
        first = _compile({'gaps': g})
        assert first.passed, first.blocking_errors
        again = _compile(first.legacy_sections)
        assert again.legacy_sections['gaps'] == first.legacy_sections['gaps']


def test_without_usable_gaps_the_catalogue_is_written():
    empty = _names({})
    assert len(empty) == 10
    assert _names({'gaps': gaps([('فجوة عامة', 'x', 'عالية', [])])}) == empty
    # every other domain keeps the organisation's gaps in the same way
    assert _names({'gaps': BANK}, 'ai') != _names({}, 'ai')


def test_priorities_are_ordered_and_limited():
    many = gaps([(f'فجوة خاصة بالفرع التشغيلي {c}', 'وصف', p, [])
                 for c, p in zip('أبتثجحخدذر', ['منخفضة', 'حرجة'] * 5)])
    names = [t['priority'] for t in gap_tasks(
        _compile({'gaps': many}).legacy_sections['gaps'])]
    assert names[:5] == ['critical'] * 5
    assert len(names) == gg.MAX_SPECIFIC_GAPS + 10


def test_zero_incident_target_is_not_read_as_a_percentage():
    pdf = ('1عدد حوادث تسرب البيانات\nالحرجة\nKRI حوادث حرجة0عدد حوادث تسرب '
           'البيانات الحرجة خلال الفترةDLP\nCISO\n2\nIAM\nKPI 100%\n')
    assert check_kpi_dlp_incident_as_percentage(pdf) == []
    bad = '| 1 | عدد حوادث تسرب البيانات الحرجة | KPI | 100% | f | s |'
    assert check_kpi_dlp_incident_as_percentage(bad)


def test_framework_cleanup_keeps_lines_and_separators():
    """api_generate_strategy joined all lines of a section, and put a
    separator after every table row."""
    src = open(os.path.join(os.path.dirname(__file__), '..', 'app.py'),
               encoding='utf-8').read()
    body = src[src.index('def clean_framework_leaks(text):'):]
    body = body[:body.index('for section_key in sections')]
    assert r"re.sub(r'\s{2,}', ' ', text)" not in body
    assert r"re.sub(r'\|\s*\|'" not in body
    assert re.search(r'if _first_row and next_line\.startswith', src)
