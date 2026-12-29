"""The REL3.3 risk-native compiler only runs where its model applies.

``compile_risk_native_artifact`` is an Arabic ERM template builder. The risk
worker used to run it on every request, so an English Cyber Security risk
analysis came back as an Arabic ERM document: the analysis's own risks were
dropped, a KRI row was filed in the register under the wrong columns, and
seven boilerplate ERM risks were added. The worker now keeps every sound
analysis, Arabic ERM included; the compiler is the fallback for text that is
not one. The generation contract and domain isolation gate still apply, except
that a security scenario the user chose may be answered in security terms.
"""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_risk_compiler_scope_')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402

CYBER_EN = """## Scenario Description

Ransomware attack against the Core Banking Database.

## Risk Register

| # | Risk | Likelihood | Impact | Score | Owner |
|---|---|---|---|---|---|
| 1 | Ransomware encrypts core database | High | Critical | 20 | CISO |
| 2 | Backup failure delays recovery | Medium | High | 12 | IT Operations Manager |

## Treatment Plan

| # | Treatment | Owner | Timeline |
|---|---|---|---|
| 1 | Deploy immutable backups | IT Operations Manager | 3 months |

## Key Risk Indicators

| KRI | Threshold | Frequency |
|---|---|---|
| Backup restore test success rate | < 95% | Monthly |
"""

SUPPLIER_EN = """## Scenario Description

Loss of a critical supplier disrupts the customer onboarding process.

## Risk Register

| # | Risk | Likelihood | Impact | Score | Owner |
|---|---|---|---|---|---|
| 1 | Supplier insolvency halts onboarding | Medium | High | 12 | Chief Risk Officer |

## Treatment Plan

| # | Treatment | Owner | Timeline |
|---|---|---|---|
| 1 | Qualify a second supplier | Procurement Manager | 3 months |
"""

CYBER_AR = """## وصف السيناريو

هجوم فدية على قاعدة بيانات العملاء الأساسية.

## سجل المخاطر

| # | الخطر | الاحتمالية | التأثير | الدرجة | المالك |
|---|---|---|---|---|---|
| 1 | تشفير قاعدة البيانات الأساسية | عالية | حرج | 20 | رئيس الأمن السيبراني |

## خطة المعالجة

| # | المعالجة | المالك | المدة |
|---|---|---|---|
| 1 | تطبيق نسخ احتياطية غير قابلة للتعديل | مدير العمليات | 3 أشهر |
"""

SUPPLY_AR = """# تحليل خطر الاعتماد على مورد واحد

## 1. وصف السيناريو

يعتمد المستشفى على مورد واحد لأدوية العناية المركزة.

## 2. تقييم المخاطر

| المعيار | الوصف | الدرجة | المبرر |
|---|---|---|---|
| الاحتمالية | احتمال الانقطاع خلال 12 شهراً | 4 | مورد وحيد |
| التأثير | الأثر على سلامة المرضى | 5 | لا بديل |

## 3. خطة المعالجة

| # | الإجراء | المالك | الموعد |
|---|---|---|---|
| 1 | تأهيل موردَين بديلَين | مدير المشتريات | Q1-2027 |
| 2 | رفع المخزون إلى 45 يوماً | مدير الصيدلية | Q1-2027 |

## 4. مؤشرات المخاطر

| المؤشر | الحد | التكرار |
|---|---|---|
| أيام المخزون المتبقي | أقل من 30 | أسبوعي |
"""

ATTACK_AR = """# تحليل خطر الهجمات السيبرانية

## 1. تقييم المخاطر

| # | الخطر | الاحتمالية | التأثير | الدرجة | المالك |
|---|---|---|---|---|---|
| 1 | تعطل نظام الفوترة بهجوم فدية | 4 | 5 | 20 | CISO |

## 2. خطة المعالجة

| # | المعالجة | المالك | المدة |
|---|---|---|---|
| 1 | بناء مركز العمليات الأمنية SOC | CISO | 6 أشهر |
| 2 | نسخ احتياطية غير قابلة للتعديل | مدير التقنية | 3 أشهر |
"""

STRATEGY_SHAPED_AR = (
    '## الرؤية والأهداف الاستراتيجية\n\nحوكمة الأمن السيبراني.\n\n'
    '## الركائز الاستراتيجية\n\n| # | الركيزة |\n|---|---|\n| 1 | الحوكمة |\n')


def _arabic_chars(text):
    return sum(1 for ch in text if '؀' <= ch <= 'ۿ')


class CompilerScopePredicateTests(unittest.TestCase):

    def test_applies_only_to_arabic_erm(self):
        f = app_mod._rel33_risk_native_compiler_applies
        self.assertTrue(f('Enterprise Risk Management', 'ar'))
        self.assertTrue(f('إدارة المخاطر المؤسسية', 'ar'))
        self.assertTrue(f('erm', 'AR'))
        self.assertFalse(f('Enterprise Risk Management', 'en'))
        for domain in ('Cyber Security', 'Data Management',
                       'Artificial Intelligence', 'Digital Transformation',
                       'Global Standards', '', None):
            for lang in ('ar', 'en', '', None):
                self.assertFalse(f(domain, lang), (domain, lang))


class RiskWorkerTests(unittest.TestCase):

    def _run(self, content, domain, lang, tid, **chosen):
        calls = {'compiler': 0}
        answers = list(content) if isinstance(content, tuple) else [content]
        self.prompts = []

        def _answer(prompt, *a, **k):
            self.prompts.append(prompt)
            return answers.pop(0) if len(answers) > 1 else answers[0]

        from release_engine_v3 import rel33_risk_native_compiler as rc_mod
        orig_gen = app_mod.generate_ai_content
        orig_compile = rc_mod.compile_risk_native_artifact

        def _spy(*a, **k):
            calls['compiler'] += 1
            return orig_compile(*a, **k)

        app_mod.generate_ai_content = _answer
        rc_mod.compile_risk_native_artifact = _spy
        app_mod.create_background_task(tid, 1, domain)
        try:
            app_mod._run_risk_generation_task(tid, 1, {
                '_prompt': 'x', 'language': lang, 'domain': domain,
                'asset': 'Core Banking Database', 'threat': 'Ransomware',
                '_risk_level': 'HIGH', 'org_name': 'Test Org',
                'sector': 'Banking', **chosen})
        finally:
            app_mod.generate_ai_content = orig_gen
            rc_mod.compile_risk_native_artifact = orig_compile
        task = app_mod.get_background_task(tid)
        result = {}
        if task and task['status'] == 'done':
            result = json.loads(task['result'])
        return task, result, calls['compiler']

    def test_english_cyber_analysis_is_kept(self):
        task, result, compiler_calls = self._run(
            CYBER_EN, 'Cyber Security', 'en', 'scope-en-cyber')
        self.assertEqual(task['status'], 'done', dict(task))
        self.assertEqual(compiler_calls, 0)
        saved = result.get('analysis') or result.get('content') or ''
        for own in ('Ransomware encrypts core database',
                    'Backup failure delays recovery',
                    'Deploy immutable backups',
                    'Backup restore test success rate'):
            self.assertIn(own, saved)
        self.assertEqual(_arabic_chars(saved), 0, 'English request got Arabic')
        self.assertNotIn('إدارة المخاطر المؤسسية', saved)
        self.assertTrue(result.get('risk_id'))

    def test_english_non_cyber_domains_are_kept(self):
        for i, domain in enumerate(('Enterprise Risk Management',
                                    'Data Management',
                                    'Artificial Intelligence')):
            with self.subTest(domain=domain):
                task, result, compiler_calls = self._run(
                    SUPPLIER_EN, domain, 'en', f'scope-en-{i}')
                self.assertEqual(task['status'], 'done', dict(task))
                self.assertEqual(compiler_calls, 0)
                saved = result.get('analysis') or result.get('content') or ''
                self.assertIn('Supplier insolvency halts onboarding', saved)
                self.assertIn('Qualify a second supplier', saved)
                self.assertEqual(_arabic_chars(saved), 0)

    def test_arabic_cyber_analysis_is_not_reframed_as_erm(self):
        task, result, compiler_calls = self._run(
            CYBER_AR, 'Cyber Security', 'ar', 'scope-ar-cyber')
        self.assertEqual(task['status'], 'done', dict(task))
        self.assertEqual(compiler_calls, 0)
        saved = result.get('analysis') or result.get('content') or ''
        self.assertIn('تشفير قاعدة البيانات الأساسية', saved)
        self.assertIn('رئيس الأمن السيبراني', saved)
        self.assertNotIn('بمنهجية إدارة المخاطر المؤسسية', saved)

    def test_sound_arabic_erm_analysis_is_kept(self):
        task, result, compiler_calls = self._run(
            SUPPLY_AR, 'إدارة المخاطر المؤسسية', 'ar', 'scope-ar-erm',
            asset='سلسلة توريد الأدوية', threat='اعتماد على مورد واحد',
            category='المخاطر التشغيلية')
        self.assertEqual(task['status'], 'done', dict(task))
        self.assertEqual(compiler_calls, 0)
        self.assertEqual(len(self.prompts), 1)
        saved = result.get('analysis') or result.get('content') or ''
        flat = ' '.join(saved.split())
        for line in SUPPLY_AR.split('\n'):
            if line.startswith('|') and '---' not in line:
                self.assertIn(line, flat)
        self.assertNotIn('الإضرار بالسمعة المؤسسية', saved)
        self.assertNotIn('قطاع الحكومي', saved)

    def test_arabic_erm_falls_back_to_the_compiler(self):
        # Strategy sections instead of an analysis: the template is better.
        _task, _result, compiler_calls = self._run(
            STRATEGY_SHAPED_AR, 'إدارة المخاطر المؤسسية', 'ar', 'scope-erm-fb',
            asset='سلسلة التوريد', threat='مورد واحد')
        self.assertEqual(compiler_calls, 1)

    def test_chosen_security_scenario_is_answered(self):
        for i, domain in enumerate(('إدارة المخاطر المؤسسية', 'المعايير العالمية')):
            with self.subTest(domain=domain):
                task, result, compiler_calls = self._run(
                    ATTACK_AR, domain, 'ar', f'scope-attack-{i}',
                    asset='نظام الفوترة', threat='الهجمات السيبرانية',
                    category='مخاطر التقنية والسيبرانية')
                self.assertEqual(task['status'], 'done', dict(task))
                self.assertEqual((compiler_calls, len(self.prompts)), (0, 1))
                saved = result.get('analysis') or result.get('content') or ''
                self.assertIn('بناء مركز العمليات الأمنية SOC', saved)

    def test_stray_security_programme_is_rewritten_once(self):
        task, result, compiler_calls = self._run(
            (ATTACK_AR, SUPPLY_AR), 'إدارة المخاطر المؤسسية', 'ar',
            'scope-stray', asset='سلسلة التوريد', threat='مورد واحد',
            category='المخاطر التشغيلية')
        self.assertEqual(task['status'], 'done', dict(task))
        self.assertEqual((compiler_calls, len(self.prompts)), (0, 2))
        self.assertIn('مركز العمليات الأمنية', self.prompts[1])
        saved = result.get('analysis') or result.get('content') or ''
        self.assertIn('تأهيل موردَين بديلَين', saved)

    def test_security_choice_predicate(self):
        f = app_mod._risk_request_is_about_security
        for yes in ('خرق البيانات', 'الهجمات العدائية', 'Data breach',
                    'أسطح هجوم جديدة', 'Information Security'):
            self.assertTrue(f('', yes, ''), yes)
        for no in ('خرق تنظيمي', 'Regulatory breach', 'توقف الأنظمة',
                   'مورد واحد', 'SLA breaches', ''):
            self.assertFalse(f('', no, ''), no)

    def test_gates_still_fail_closed_without_the_compiler(self):
        # Strategy-shaped output for a non-ERM request is refused, not saved.
        con = sqlite3.connect(os.environ['DATABASE_PATH'])
        before = con.execute('select count(*) from risks').fetchone()[0]
        con.close()
        task, result, compiler_calls = self._run(
            STRATEGY_SHAPED_AR, 'Data Management', 'ar', 'scope-strategy')
        self.assertEqual(compiler_calls, 0)
        self.assertEqual(task['status'], 'error', dict(task))
        con = sqlite3.connect(os.environ['DATABASE_PATH'])
        after = con.execute('select count(*) from risks').fetchone()[0]
        con.close()
        self.assertEqual(before, after)

    def _risk_rows(self):
        con = sqlite3.connect(os.environ['DATABASE_PATH'])
        n = con.execute('select count(*) from risks').fetchone()[0]
        con.close()
        return n

    def test_strategy_only_output_is_refused_in_the_cyber_domain(self):
        # The cyber domain is exempt from the isolation gate's content
        # checks, and the generation contract "passes" a strategy-only
        # response by removing every section. The worker must not fall back
        # to the original text.
        cases = (
            ('en', '## Vision\n\nBe the most secure bank.\n\n'
                   '## Strategic Pillars\n\n| # | Pillar |\n|---|---|\n'
                   '| 1 | Governance |\n'),
            ('ar', STRATEGY_SHAPED_AR),
        )
        for i, (lang, content) in enumerate(cases):
            with self.subTest(lang=lang):
                before = self._risk_rows()
                task, _result, compiler_calls = self._run(
                    content, 'Cyber Security', lang, f'scope-strat-cyber-{i}')
                self.assertEqual(compiler_calls, 0)
                self.assertEqual(task['status'], 'error', dict(task))
                self.assertEqual(self._risk_rows(), before)

    def test_unstructured_output_is_refused(self):
        before = self._risk_rows()
        task, _result, _calls = self._run(
            'Ransomware is a serious threat and should be addressed.',
            'Cyber Security', 'en', 'scope-unstructured')
        self.assertEqual(task['status'], 'error', dict(task))
        self.assertEqual(task['error'], 'rel33_risk_generation_not_risk_native')
        self.assertEqual(self._risk_rows(), before)

    def test_risk_native_predicate(self):
        f = app_mod._risk_analysis_has_risk_native_content
        self.assertTrue(f(CYBER_EN))
        self.assertTrue(f(CYBER_AR))
        self.assertTrue(f(SUPPLIER_EN))
        self.assertTrue(f('## Treatment Plan\n\n| a |\n|---|\n| b |\n'))
        for bad in ('', None, 'plain text', STRATEGY_SHAPED_AR,
                    '## Vision\n\ntext\n', '## Risk Register\n',
                    '## Scenario Description\n\nOnly a scenario.\n'):
            self.assertFalse(f(bad), bad)

    def test_cyber_content_in_non_cyber_domain_is_still_refused(self):
        task, result, compiler_calls = self._run(
            CYBER_EN, 'Data Management', 'en', 'scope-contam',
            asset='Customer records', threat='Poor data quality')
        self.assertEqual(task['status'], 'error', dict(task))


if __name__ == '__main__':
    unittest.main()
