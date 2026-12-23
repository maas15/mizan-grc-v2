"""Selection-derived statements are written into the generated sections
before the save audits.

Seen on staging (three refused generations, ISO 27001 + NIST CSF): the
convergence loop audits the AI-written sections *before* the canonical
compiler runs, so fixes made only in the compiler never reached it. The
defects changed from run to run (isms / annex_a_controls / risk_assessment /
compliance objective) with the AI's wording.
"""
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import pytest

from release_engine_v3 import framework_selection_projection as fsp

ISO_NIST = ['NIST CSF 2.0 (Cybersecurity Framework)', 'ISO 27001:2022 (ISMS)']
ECC = ['NCA ECC (Essential Cybersecurity Controls)']

VISION_NO_COMPLIANCE_ROW = (
    '## الرؤية والأهداف الاستراتيجية\n\nرؤية المنظمة.\n\n'
    '| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |\n'
    '|---|---|---|---|---|\n'
    '| 1 | تأسيس حوكمة الأمن السيبراني | اعتماد هيكل CISO | قيادة واضحة | 6 أشهر |\n'
    '| 2 | تشغيل مركز العمليات الأمنية | تغطية SIEM للأصول الحرجة | تقليل زمن الكشف | 12 شهراً |\n')
VISION_ECC_ROW = VISION_NO_COMPLIANCE_ROW + (
    '| 3 | تحقيق الامتثال لضوابط NCA ECC | امتثال 90% | متطلب تنظيمي | 18 شهراً |\n')
VISION_AI_ISO_ROW = VISION_NO_COMPLIANCE_ROW + (
    '| 3 | الحصول على شهادة ISO 27001 والامتثال لها | شهادة معتمدة | ثقة العملاء | 18 شهراً |\n')


def _sections(vision):
    return {
        'vision': vision,
        'pillars': '## الركائز الاستراتيجية\n\nحوكمة وسياسات معتمدة.\n',
        'environment': ('## البيئة التنظيمية والتهديدات\n\n'
                        '**السياق التنظيمي:** متطلبات تنظيمية.\n\n'
                        '**سياق التهديدات:** برامج الفدية.\n'),
        'gaps': '## تحليل الفجوات\n\nفجوات.\n',
        'roadmap': '## خارطة الطريق التنفيذية\n\nمبادرات.\n',
        'kpis': '## مؤشرات الأداء الرئيسية\n\nمؤشرات.\n',
        'confidence': '## تقييم الثقة والمخاطر\n\nدرجة الثقة: 75%\n',
    }


@pytest.mark.parametrize('vision', [
    VISION_NO_COMPLIANCE_ROW, VISION_ECC_ROW, VISION_AI_ISO_ROW])
def test_generated_sections_satisfy_the_selection_gates(vision):
    import app as app_module
    sections = _sections(vision)
    before_cov = app_module._compute_missing_selected_framework_coverage(
        sections, ISO_NIST, domain='Cyber Security', lang='ar')
    assert before_cov, 'fixture should start with coverage gaps'
    applied = fsp.apply_selected_framework_guarantees(
        sections, 'Cyber Security', ISO_NIST, 'ar')
    assert set(applied) == {
        'iso27001_isms_context', 'nist_csf_context', 'compliance_objective'}
    assert app_module._compute_missing_selected_framework_coverage(
        sections, ISO_NIST, domain='Cyber Security', lang='ar') == []
    assert app_module._compute_missing_compliance_objective(
        sections, ISO_NIST, domain='Cyber Security', lang='ar') == []
    # second call changes nothing
    snapshot = dict(sections)
    assert fsp.apply_selected_framework_guarantees(
        sections, 'Cyber Security', ISO_NIST, 'ar') == []
    assert sections == snapshot


def test_row_is_appended_only_when_no_compliance_row_exists():
    s1 = _sections(VISION_NO_COMPLIANCE_ROW)
    fsp.apply_selected_framework_guarantees(s1, 'Cyber Security', ISO_NIST, 'ar')
    rows1 = [l for l in s1['vision'].split('\n') if l.startswith('| ') and l[2].isdigit()]
    assert len(rows1) == 3 and rows1[-1].startswith('| 3 |')
    assert all(r.count('|') == rows1[0].count('|') for r in rows1)
    s2 = _sections(VISION_ECC_ROW)
    fsp.apply_selected_framework_guarantees(s2, 'Cyber Security', ISO_NIST, 'ar')
    rows2 = [l for l in s2['vision'].split('\n') if l.startswith('| ') and l[2].isdigit()]
    assert len(rows2) == 3 and 'NCA ECC' not in rows2[-1]


@pytest.mark.parametrize('selected', [[], ECC,
                                      ECC + ['NCA DCC (Data Cybersecurity Controls)']])
def test_default_selections_are_left_alone(selected):
    sections = _sections(VISION_ECC_ROW)
    snapshot = dict(sections)
    assert fsp.apply_selected_framework_guarantees(
        sections, 'Cyber Security', selected, 'ar') == []
    assert sections == snapshot


def test_convergence_applies_the_guarantees_before_its_first_audit(monkeypatch):
    import app as app_module
    seen = {}

    def fake_audit(sections, *a, **k):
        seen.setdefault('env', sections.get('environment', ''))
        seen.setdefault('vision', sections.get('vision', ''))
        return []

    monkeypatch.setattr(app_module, '_final_strategy_audit', fake_audit)
    sections = _sections(VISION_NO_COMPLIANCE_ROW)
    app_module.converge_strategy_sections(
        sections, 'ar', 'Cyber Security', 'NIST CSF + ISO 27001',
        ctx={'frameworks': ISO_NIST}, max_iter=1)
    assert 'ISMS' in seen['env'] and 'NIST' in seen['env']
    assert 'الأطر المختارة' in seen['vision']
