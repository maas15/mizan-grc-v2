"""Tasks extracted from a strategy follow the tables' own headers.

Staging: the unified task register showed the formula as the KPI target,
turned the formula table and assessment steps into KPI tasks, and held no
initiative, gap or roadmap task from Arabic strategies.
"""
import re
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')

import pytest

from release_engine_v3 import strategy_task_rows as rows
from release_engine_v3.rel32_compiler import (
    compile_canonical_strategy_document,
)

AR=dict(pillars='### حوكمة ونموذج التشغيل\n\n| المبادرة | الوصف | المخرج المتوقع | المسؤول |\n|---|---|---|---|\n| سياسات الحوكمة السيبرانية | اعتماد وتحديث السياسات | مكتبة سياسات | CISO |\n| مصفوفة RACI | توزيع المسؤوليات | مصفوفة معتمدة | CISO |\n',
gaps='| # | الفجوة | الوصف | الأولوية | الحالة |\n|---|---|---|---|---|\n| 1 | ضعف ضوابط منع تسرب البيانات | تفعيل DLP | متوسطة | مفتوحة |\n| 2 | غياب وظيفة CISO | تأسيس حوكمة CISO | عالية | مفتوحة |\n\n#### دليل تطبيق الفجوة 1\n\n| الخطوة | الإجراء | المسؤول | الإطار الزمني | الناتج |\n|---|---|---|---|---|\n| 1 | تفعيل DLP | مدير | 6-12 شهراً | إغلاق |\n',
roadmap='| المرحلة | الإطار الزمني | المبادرة | المالك | المخرج | الإطار |\n|---|---|---|---|---|---|\n| المرحلة 1: تأسيس | 1-6 أشهر | تأسيس إدارة الأمن السيبراني | CISO | هيكل معتمد | ISO |\n| المرحلة 2: تمكين | 7-18 شهر | تشغيل SOC و SIEM | مدير SOC | مركز تشغيلي | ISO |\n',
kpis='| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |\n|---|---|---|---|---|---|---|---|\n| 1 | متوسط زمن اكتشاف الحوادث | KPI | أقل من 4 ساعات | مجموع الأزمنة / عدد الحوادث | SIEM | شهري | مدير SOC |\n| 2 | نضج الحوكمة | KPI | ≥ 90% | معتمدة / مطلوبة × 100 | الحوكمة | ربع سنوي | CISO |\n| 3 | تغطية MFA | KPI | ≥ 95% | مشمولة / إجمالي × 100 | IAM | شهري | مدير IAM |\n\n### صيغة الاحتساب\n\n| # | المؤشر | صيغة الاحتساب | مصدر البيانات |\n|---|---|---|---|\n| 1 | متوسط زمن اكتشاف الحوادث | مجموع الأزمنة / عدد الحوادث | SIEM |\n| 2 | نضج الحوكمة | معتمدة / مطلوبة × 100 | الحوكمة |\n| 3 | تغطية MFA | مشمولة / إجمالي × 100 | IAM |\n')
T=' <!-- trace:section=x;key=row_1 -->'
EN=dict(pillars='### Pillar 1: Governance\n\n| # | Initiative | Description | Expected Deliverable |\n|---|---|---|---|\n| 1 | Committee | Constitute a committee | Charter'+T+' |\n',
gaps='| # | Gap | Description | Priority | Status |\n|---|---|---|---|---|\n| 1 | Absence of office | No unit exists | Critical | Not Started'+T+' |\n',
roadmap='| # | Activity | Owner | Timeline | Deliverable |\n|---|---|---|---|---|\n| 1 | Establish AI Governance Committee and appoint AI Ethics Officer; define AI governance charter aligned to SDAIA AI Governance Framework | Head | Month 1–2 | Charter'+T+' |\n| 2 | Short activity | Lead | Month 3–4 | Register'+T+' |\n',
kpis='| # | KPI Description | Target Value | Calculation Formula | Justification | Timeframe |\n|---|---|---|---|---|---|\n| 1 | Inventory Rate | KPI | ≥ 95% | (Registered / Total) × 100 | Registry'+T+' |\n| 2 | Bias Rate | KRI | ≤ 5% | (Flagged / Total) × 100 | Bias tool'+T+' |\n\n#### KPI #1 Assessment Guide: Inventory Rate\n\n| Step | Action | Tool / System | Owner | Output |\n|---|---|---|---|---|\n| 1 | Extract the list | Registry | Head | List |\n| 2 | Cross-reference | Registry | Lead | Report |\n')


def test_arabic_kpis_carry_target_formula_frequency_and_owner():
    tasks = rows.kpi_tasks(AR['kpis'])
    assert len(tasks) == 3  # the formula table adds nothing
    assert tasks[0]['title'] == 'متوسط زمن اكتشاف الحوادث'
    assert tasks[0]['description'].split('\n') == [
        'KPI', 'المستهدف: أقل من 4 ساعات', 'صيغة الاحتساب: مجموع الأزمنة / عدد الحوادث',
        'التكرار: شهري']
    assert tasks[0]['owner'] == 'مدير SOC'


def test_typed_rows_under_the_old_header_and_guides():
    tasks = rows.kpi_tasks(EN['kpis'])
    assert [t['title'] for t in tasks] == ['Inventory Rate', 'Bias Rate']
    assert 'Target: ≥ 95%' in tasks[0]['description']
    assert 'trace:' not in tasks[0]['description']


def test_legacy_eight_column_kpi_table():
    text = ('| # | KPI | Description | Current | Target | Justification | '
            'Timeframe | Source |\n|---|---|---|---|---|---|---|---|\n'
            '| 1 | Patch rate | Patched hosts | 50% | 95% | Risk | 12 months '
            '| Scanner |\n')
    assert rows.kpi_tasks(text)[0]['description'] == (
        'Target: 95%\nTimeframe: 12 months')


def test_arabic_gaps_with_feminine_priorities_and_no_guide_steps():
    assert [(t['title'], t['priority']) for t in rows.gap_tasks(AR['gaps'])] == [
        ('ضعف ضوابط منع تسرب البيانات', 'medium'), ('غياب وظيفة CISO', 'high')]


def test_roadmap_both_layouts():
    ar = rows.roadmap_tasks(AR['roadmap'])
    assert [(t['title'], t['owner'], t['priority']) for t in ar] == [
        ('تأسيس إدارة الأمن السيبراني', 'CISO', 'high'),
        ('تشغيل SOC و SIEM', 'مدير SOC', 'medium')]
    en = rows.roadmap_tasks(EN['roadmap'])
    assert len(en) == 2 and len(en[0]['title']) > 100


def test_month_ten_is_not_month_one():
    text = EN['roadmap'].replace('Month 3–4', 'Month 10–11')
    assert [t['priority'] for t in rows.roadmap_tasks(text)] == [
        'high', 'medium']


def test_initiatives_keep_their_pillar():
    assert rows.initiative_tasks(AR['pillars'])[0]['title'] == (
        'حوكمة ونموذج التشغيل: سياسات الحوكمة السيبرانية')
    assert rows.initiative_tasks(EN['pillars'])[0]['title'] == (
        'Governance: Committee')


@pytest.mark.parametrize('lang', ['ar', 'en'])
@pytest.mark.parametrize('domain', ['cyber', 'data', 'ai', 'dt', 'erm', 'global'])
def test_every_domain_yields_all_task_kinds(domain, lang):
    s = compile_canonical_strategy_document({}, {
        'domain': domain, 'lang': lang,
        'document_type': 'strategy'}).legacy_sections
    kpis = rows.kpi_tasks(s['kpis'])
    assert len(kpis) >= 10
    assert all(re.search('(?:Target|المستهدف): ', t['description']) for t in kpis)
    assert len(rows.gap_tasks(s['gaps'])) == 10
    assert len(rows.roadmap_tasks(s['roadmap'])) >= 10
    assert len(rows.initiative_tasks(s['pillars'])) == 12


def test_pipes_store_the_extracted_rows():
    import app
    with app.app.test_request_context():
        ids = app.pipe_kpis_to_tasks(AR['kpis'], 1, 'Cyber Security')
        assert len(ids) == 3
        conn = app.get_db()
        row = conn.execute('SELECT title, description, owner, category, '
                           'source_type FROM project_tasks WHERE id = ?',
                           (ids[1],)).fetchone()
        conn.execute('DELETE FROM project_tasks WHERE id IN (?, ?, ?)', ids)
        conn.commit()
    assert row['title'] == 'نضج الحوكمة' and row['owner'] == 'CISO'
    assert 'المستهدف: ≥ 90%' in row['description']
    assert (row['category'], row['source_type']) == ('kpi', 'ai_strategy')
