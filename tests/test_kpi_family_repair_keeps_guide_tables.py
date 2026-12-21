"""The KPI family repair rebuilds the main KPI table only.

It used to rewrite every numbered table row in the KPI section, so the step
rows of each "KPI #N Assessment Guide" table were blanked.
"""
from release_engine.kpi_model import repair_kpi_canonical_families

_EN = """## 6. KPIs

| # | Metric | Type KPI/KRI | Target Value | Calculation Formula | Data Source | Owner | Frequency | Timeframe |
|---|---|---|---|---|---|---|---|---|
| 1 | AI Governance Policy Compliance Rate | KPI | >= 95% | (Compliant initiatives / Total initiatives) x 100 | AI register | AI Ethics Officer | Quarterly | 12 months |
| 2 | Model Explainability Coverage | KPI | 100% | (Documented models / High-risk models) x 100 | Model registry | Model Risk Manager | Quarterly | 18 months |

### KPI Assessment Guidelines

#### KPI #1 Assessment Guide: AI Governance Policy Compliance Rate

| Step | Action | Tool / System | Owner | Output |
|---|---|---|---|---|
| 1 | Extract the source records | AI Model Registry | AI Ethics Officer | Source extract |
| 2 | Cross-reference the approved register | AI Model Registry | Model Risk Manager | Reconciled list |
| 3 | Recalculate and report the indicator | Dashboard | Head of AI Governance | Quarterly report |

**Formula:** (Compliant initiatives / Total initiatives) x 100

#### KPI #2 Assessment Guide: Model Explainability Coverage

| Step | Action | Tool / System | Owner | Output |
|---|---|---|---|---|
| 1 | List the high-risk models | Model registry | Model Risk Manager | Model list |
| 2 | Check explainability documentation | Model registry | AI Compliance Lead | Coverage record |
"""

_AR = """## 6. مؤشرات الأداء

| # | وصف المؤشر | النوع KPI/KRI | القيمة المستهدفة | صيغة الاحتساب | مصدر البيانات | المالك | التكرار | الإطار الزمني |
|---|---|---|---|---|---|---|---|---|
| 1 | نسبة الالتزام بسياسات الحوكمة | KPI | 95% | (المبادرات الملتزمة / إجمالي المبادرات) × 100 | سجل الحوكمة | مسؤول الأخلاقيات | ربع سنوي | 12 شهراً |

### أدلة تقييم مؤشرات الأداء

#### دليل تقييم المؤشر رقم 1: نسبة الالتزام بسياسات الحوكمة

| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |
|---|---|---|---|---|
| 1 | استخراج السجلات المصدرية | سجل النماذج | مسؤول الأخلاقيات | مستخرج السجلات |
| 2 | مطابقة السجل المعتمد | سجل النماذج | مدير المخاطر | قائمة مطابقة |
"""


def _repair(text, lang):
    out, diag = repair_kpi_canonical_families(
        {'kpis': text}, lang=lang, backend={'domain': 'ai'})
    return out['kpis'], diag


def test_english_guide_step_rows_survive_the_repair():
    out, _ = _repair(_EN, 'en')
    for cell in ('Extract the source records',
                 'Cross-reference the approved register',
                 'Recalculate and report the indicator',
                 'List the high-risk models',
                 'Check explainability documentation'):
        assert cell in out
    assert out.count('| Step | Action | Tool / System | Owner | Output |') == 2


def test_arabic_guide_step_rows_survive_the_repair():
    out, _ = _repair(_AR, 'ar')
    assert 'استخراج السجلات المصدرية' in out
    assert 'مطابقة السجل المعتمد' in out


def test_main_table_rows_are_still_present_and_numbered():
    out, diag = _repair(_EN, 'en')
    assert 'AI Governance Policy Compliance Rate | KPI' in out
    assert 'Model Explainability Coverage | KPI' in out
    assert not diag['blocking_errors']


def test_duplicate_main_rows_are_still_merged():
    dup = _EN.replace(
        '\n\n### KPI Assessment Guidelines',
        '\n| 3 | Model Explainability Coverage | KPI | 100% | '
        '(Documented models / High-risk models) x 100 | Model registry | '
        'Model Risk Manager | Quarterly | 18 months |'
        '\n\n### KPI Assessment Guidelines', 1)
    out, diag = _repair(dup, 'en')
    main = out.split('### KPI Assessment Guidelines')[0]
    assert main.count('Model Explainability Coverage') == 1
    assert diag['dropped_duplicate_rows'] == ['Model Explainability Coverage']
    # the guide tables after the main table are untouched
    assert 'Check explainability documentation' in out
