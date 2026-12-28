"""Vision, objectives, pillars, risks and maturity of an Arabic cyber strategy
come from what the user entered; the page after generation agrees with the
viewer."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault('ADMIN_PASSWORD', 'test-only')
os.environ.setdefault('DATABASE_PATH', os.path.join(
    tempfile.mkdtemp(prefix='org-inputs-'), 'test.db'))

from release_engine.arabic_language_gate import _find_residues, _repair_text
from release_engine_v3 import document_quality_spec as dqs
from release_engine_v3 import org_facts, org_sections
from release_engine_v3.rel32_compiler import compile_canonical_strategy_document


def _gaps(rows):
    out = ['## تحليل الفجوات', '', '| # | الفجوة | الوصف | الأولوية | الحالة |',
           '|---|---|---|---|---|']
    for i, (name, desc, prio, _s) in enumerate(rows, 1):
        out.append(f'| {i} | {name} | {desc} | {prio} | مفتوحة |')
    for i, (name, _d, _p, steps) in enumerate(rows, 1):
        out += ['', f'#### دليل تنفيذ الفجوة رقم {i}: {name}', '',
                '| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |',
                '|---|---|---|---|---|']
        out += [f'| {k} | {a} | {o} | الشهر {k} | {r} |'
                for k, (a, o, r) in enumerate(steps, 1)]
    return '\n'.join(out)


BANK = _gaps([
    ('أجهزة الصراف الآلي دون عزل شبكي', 'اتصال الأجهزة بشبكة الفروع العامة '
     'دون تقسيم شبكي', 'حرجة',
     [('مسح شبكة أجهزة الصراف', 'مدير الشبكات', 'مخطط الشبكة'),
      ('تنفيذ العزل في الفروع', 'مدير الشبكات', 'شبكة معزولة')]),
    ('الحسابات المشتركة بين الفروع دون مراجعة',
     'حسابات مدراء مشتركة عبر الفروع بلا مراجعة دورية', 'حرجة',
     [('حصر الحسابات المشتركة', 'مدير الهوية', 'سجل الحسابات')]),
    ('محدودية تغطية SIEM للأصول الحرجة', 'سجلات الفروع خارج المراقبة',
     'عالية', [('ربط سجلات الفروع', 'مدير SOC', 'تقرير تغطية')]),
])
HOSPITAL = _gaps([
    ('أجهزة طبية متصلة بلا تصحيحات أمنية', 'أنظمة منتهية الدعم في الأشعة',
     'حرجة', [('حصر الأجهزة الطبية', 'مدير الهندسة الطبية', 'سجل الأجهزة')]),
    ('غياب خطة تشغيل يدوية عند توقف نظام الملف الصحي',
     'يتوقف الطوارئ عند تعطل النظام', 'حرجة',
     [('إعداد إجراءات العمل اليدوي', 'مدير الطوارئ', 'إجراءات معتمدة')]),
])


def _compile(gaps, frameworks=('NCA ECC',), **sections):
    return compile_canonical_strategy_document(
        dict(sections, gaps=gaps),
        dict(domain='cyber', lang='ar', document_type='strategy',
             selected_frameworks=list(frameworks)))


@pytest.mark.parametrize('gaps', [BANK, HOSPITAL])
def test_sections_pass_the_document_checks(gaps):
    res = _compile(gaps)
    s = res.legacy_sections
    assert not dqs.check_strategic_objectives_positive_model(s['vision'])
    assert not dqs.check_so_families_present(s['vision'])[0]
    assert not dqs.check_pillar_positive_model(s['pillars'])
    assert not dqs.check_risk_register_schema(s['confidence'])[0]
    assert res.passed, res.blocking_errors


def test_two_organisations_get_different_sections():
    bank = _compile(BANK).legacy_sections
    hosp = _compile(HOSPITAL).legacy_sections
    for key in ('vision', 'pillars', 'confidence'):
        assert 'أجهزة الصراف الآلي دون عزل شبكي' in bank[key], key
        assert 'أجهزة طبية متصلة' in hosp[key], key
        assert 'الصراف' not in hosp[key] and 'طبية' not in bank[key], key
    assert 'توسيع الرصد والكشف القائم' in bank['vision']
    assert '| تشغيل SOC/SIEM |' not in bank['pillars']
    assert '| تشغيل SOC/SIEM |' in hosp['pillars']
    assert 'مدير الهندسة الطبية' in hosp['pillars']


def test_compiling_a_saved_document_again_changes_nothing():
    first = _compile(BANK).legacy_sections
    again = compile_canonical_strategy_document(
        dict(first), dict(domain='cyber', lang='ar', document_type='strategy',
                          selected_frameworks=['NCA ECC'])).legacy_sections
    for key in ('vision', 'pillars', 'confidence', 'gaps'):
        assert again[key] == first[key], key


def test_without_own_gaps_the_catalogue_is_used():
    s = _compile('').legacy_sections
    assert not org_sections.has_own_initiatives(s['pillars'])
    assert 'امتثال تنظيمي' in s['confidence']


def test_later_repair_keeps_the_pillars_of_the_organisation():
    from release_engine.rel31_acceptance_checks import (
        repair_rel31_canonical_sections,
    )
    s = _compile(BANK).legacy_sections
    out, _ = repair_rel31_canonical_sections(
        dict(s), lang='ar', domain='cyber', backend={})
    assert 'أجهزة الصراف الآلي دون عزل شبكي' in out['pillars']


DRAFT = '''## 1. الرؤية والأهداف

**الرؤية الاستراتيجية:**
يتطلع البنك خلال ثلاث سنوات إلى قنوات رقمية آمنة تعمل دون انقطاع، وتُدار فيها الصلاحيات بوضوح، وتُكشف فيها محاولات الاحتيال مبكراً.

| # | الهدف |
|---|---|
| 1 | هدف |

## 2. الركائز
نص آخر
'''


def _vision_with_facts(draft, frameworks=('NCA ECC',)):
    import app as mizan
    with mizan.app.app_context():
        org_facts.remember(org_name='بنك الاختبار', maturity='defined',
                           frameworks=list(frameworks))
        org_facts.remember_draft(draft)
        return _compile(BANK, frameworks).legacy_sections


def test_lost_vision_paragraph_comes_back_from_the_draft():
    s = _vision_with_facts(DRAFT)
    assert 'قنوات رقمية آمنة' in s['vision']
    assert 'نص آخر' not in s['vision']


def test_vision_is_written_from_the_inputs_when_the_draft_has_none():
    s = _vision_with_facts('## 1. الرؤية\n\n| # | الهدف |\n|---|---|\n')
    assert 'بنك الاختبار' in s['vision']
    assert 'أجهزة الصراف الآلي دون عزل شبكي' in s['vision'].split('| #')[0]


def test_draft_paragraph_naming_another_framework_is_not_used():
    s = _vision_with_facts(DRAFT.replace('مبكراً', 'مبكراً وفق ISO 27001'))
    assert 'ISO 27001' not in s['vision']


def test_maturity_is_the_level_the_user_chose():
    s = _vision_with_facts(DRAFT)
    assert '(defined)' in s['confidence']
    again = compile_canonical_strategy_document(
        dict(s), dict(domain='cyber', lang='ar', document_type='strategy',
                      maturity_level='developing',
                      selected_frameworks=['NCA ECC'])).legacy_sections
    assert '(defined)' in again['confidence']


def test_words_with_preposition_letters_are_not_split():
    text = 'خدمات المستفيدين في الجامعات والخلفية والمكلفين والثقافية'
    assert _repair_text(text) == text and not _find_residues(text)
    assert _repair_text('الحمايةضدالتهديدات').startswith('الحماية ضد')
    assert 'البيانات في' in _repair_text('البياناتفيالنقل')


def test_long_cells_end_on_a_whole_word():
    import professional_strategy_render as psr
    text = 'اعتماد مصفوفة الصلاحيات ومراجعتها دورياً ' * 6
    cut = psr._truncate_cell_for_profile(text, {'max_cell_len': 90})
    assert cut.endswith('…') and len(cut) <= 90
    assert set(cut.rstrip('…').split()) <= set(text.split())


def test_page_after_generation_shows_the_kpis_of_the_viewer():
    import app as mizan
    s = _compile(BANK, ['NCA ECC', 'SAMA CSF']).legacy_sections
    content = '\n\n'.join(s[k] for k in ('vision', 'gaps', 'kpis'))
    with mizan.app.app_context():
        db = mizan.get_db()
        cur = db.execute(
            "INSERT INTO strategies (user_id, domain, org_name, content, "
            "language, selected_frameworks) VALUES (?,?,?,?,?,?)",
            (1, 'Cyber Security', 'x', content, 'ar',
             json.dumps(['NCA ECC', 'SAMA CSF'])))
        row = db.execute('SELECT * FROM strategies WHERE id = ?',
                         (cur.lastrowid,)).fetchone()
        shown = mizan._strategy_display_content(content, row)
        secs = mizan._sections_as_viewer(
            cur.lastrowid, {'vision': 'x', 'kpis': 'x', 'roadmap': 'kept'})
        kpis = secs['kpis']
        db.rollback()
    assert kpis.startswith('## ') and kpis.strip() in shown
    assert 'أقل من 5%' in kpis
    assert secs['vision'].strip() in shown and '12-18 شهراً' in secs['vision']
    assert secs['roadmap'] == 'kept'      # not in the saved text
    assert mizan._sections_as_viewer(None, {'kpis': 'x'}) == {'kpis': 'x'}


@pytest.mark.skipif(not shutil.which('node'), reason='node is not installed')
def test_assessment_guides_keep_their_own_columns():
    js = '''
const fs=require('fs'),vm=require('vm');
const c={console,document:{createElement:()=>({})}};c.window=c;
vm.createContext(c);
vm.runInContext(fs.readFileSync('static/js/rel32-preview-table-schema.js','utf8'),c);
const d=c.Rel32PreviewTableSchema.detectRel32PreviewSchema;
console.log(JSON.stringify([
 d(['المؤشر','طريقة التقييم','صيغة الاحتساب','مصدر البيانات','دورية القياس','المالك','الحد المستهدف','دليل القبول','تفسير النتيجة']),
 d(['الخطوة','الإجراء','الأداة/النظام','المسؤول','المخرج']),
 d(['الخطوة','الإجراء','المسؤول','الإطار الزمني','الناتج']),
 d(['#','وصف المؤشر','النوع','القيمة المستهدفة','صيغة الاحتساب','مصدر','التكرار','المالك'])]));
'''
    out = subprocess.run(['node', '-e', js], cwd=ROOT, capture_output=True,
                         text=True, check=True).stdout
    assert json.loads(out.strip().splitlines()[-1]) == [
        None, None, 'gap_action', 'kpi_main']
