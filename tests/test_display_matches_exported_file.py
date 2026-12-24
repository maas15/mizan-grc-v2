"""The on-screen copy of a saved strategy follows the presentation rules of
its exported file."""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

from release_engine_v3 import display_parity as dp

ROADMAP = (
    '## خارطة الطريق التنفيذية\n\n'
    '| المرحلة | الفترة | المبادرة | المسؤول | المخرج المتوقع | الإطار المرتبط |\n'
    '|---|---|---|---|---|---|\n'
    '| المرحلة 1: تأسيس | 1-6 أشهر | أ | م | خ | إ |\n'
    '| المرحلة 2: تمكين وتشغيل | 7-18 شهر | ب | م | خ | إ |\n'
    '| المرحلة 3: تحسين واستدامة | 19-24 شهر | ج | م | خ | إ |\n'
    '| المرحلة 1: تأسيس | 1-6 أشهر | د | م | خ | إ |\n')

KPIS = (
    '## مؤشرات الأداء الرئيسية\n\n'
    '| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | '
    'التكرار | المالك |\n|---|---|---|---|---|---|---|---|\n'
    '| 1 | نسبة تغطية تشفير البيانات الحساسة | KPI | ≥ 97% | أصول مشفرة / '
    'إجمالي الأصول الحساسة × 100 | منصة التشفير | شهري | مدير حماية البيانات |\n'
    '| 2 | معدل نجاح تمارين التوعية ومقاومة التصيد | KRI | ≥ 85% | المشاركون '
    'الناجحون / إجمالي المشاركين × 100 | منصة التوعية | ربع سنوي | مدير التوعية |\n'
    '\n#### دليل تقييم المؤشر رقم 2: معدل نجاح تمارين التوعية ومقاومة التصيد\n')


def test_roadmap_is_shown_in_phase_order():
    out = dp.sort_roadmap_table(ROADMAP)
    rows = [ln for ln in out.split('\n') if ln.startswith('| المرحلة ')
            and '---' not in ln and 'الفترة' not in ln]
    assert [r.split('|')[3].strip() for r in rows] == ['أ', 'د', 'ب', 'ج']


def test_sorted_roadmap_is_left_alone():
    once = dp.sort_roadmap_table(ROADMAP)
    assert dp.sort_roadmap_table(once) == once


def test_phishing_indicator_is_shown_as_exported():
    out = dp.kpi_rows_as_exported(KPIS, 'ar', 'Cyber Security')
    assert 'معدل نجاح تمارين التوعية ومقاومة التصيد' not in out
    assert 'دليل تقييم المؤشر رقم 2: معدل فشل اختبارات التصيد' in out
    row = [ln for ln in out.split('\n') if ln.startswith('| 2 |')][0]
    assert 'فشلوا' in row and '85' not in row


def test_other_kpi_rows_keep_their_values():
    out = dp.kpi_rows_as_exported(KPIS, 'ar', 'Cyber Security')
    row = [ln for ln in out.split('\n') if ln.startswith('| 1 |')][0]
    assert row == [ln for ln in KPIS.split('\n') if ln.startswith('| 1 |')][0]


def test_voluntary_wording_only_for_voluntary_selection():
    s = ('وتشمل الأُطر التنظيمية المختارة المُلزِمة لـمنظمتي: NIST CSF 2.0.')
    vol = dp.display_as_exported(
        s, lang='ar', domain='cyber',
        selected=['NIST CSF 2.0 (Cybersecurity Framework)'])
    assert 'المعايير المرجعية المختارة' in vol
    man = dp.display_as_exported(
        s, lang='ar', domain='cyber',
        selected=['NCA ECC (Essential Cybersecurity Controls)'])
    assert man == s


def test_other_domains_are_not_touched_by_the_kpi_rule():
    assert dp.display_as_exported(KPIS, lang='ar', domain='ai') == KPIS
