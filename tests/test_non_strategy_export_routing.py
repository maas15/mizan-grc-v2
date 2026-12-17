"""Policy / audit / risk / derived-report export routing.

Before this suite existed, the only document type that could be exported from
the UI was a strategy:

  * DOCX: domain.html sent ``strategy_id`` (falling back to the policy/audit/
    risk id) and ``_docx_saved_reference_dispatch`` refused it with
    ``saved_reference_namespace_conflict``.
  * PDF: ``_rel33_export_document_type`` folded policy/audit to 'strategy', so
    the async forwarder asked the inner route for a strategy and the strategy
    completeness gate blocked it.
  * With either of those removed, Arabic exports went to the REL3 strategy
    exporter and produced a compiled strategy instead of the document, and
    English DOCX exports hit ``rel32_docx_export_bypass_detected``.
  * ``_split_risk_markdown`` overwrote sections that classified to the same
    key, dropping the risk register from Arabic risk exports.

These tests export real documents through the routes and read the bytes back.
"""

from __future__ import annotations

import io
import os
import re
import sys
import tempfile
import time
import unicodedata
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix='test_non_strategy_export_')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('DATABASE_URL', 'sqlite:///' + os.path.join(_TMP, 'test.db'))
os.environ.setdefault('DATABASE_PATH', os.path.join(_TMP, 'test.db'))
os.environ.setdefault('OPENAI_API_KEY', '')
os.environ.setdefault('REL2_SKIP_EXPORT_EVIDENCE', '1')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import app as app_mod  # noqa: E402
from release_engine_v3.rel33_risk_artifact import _split_risk_markdown  # noqa: E402

POLICY_EN = """# Access Control Policy

## 1. Executive Summary

This policy establishes the access control requirements for Test Org.

## 2. Policy Statements

| # | Statement | Control Reference | Owner |
|---|---|---|---|
| 1 | Access follows least privilege | ECC 2-2-1 | CISO |
| 2 | Privileged access requires MFA | ECC 2-2-3 | IAM Lead |

## 3. Roles and Responsibilities

| Role | Responsibility |
|---|---|
| System Owners | Review access quarterly |
"""

POLICY_AR = """# سياسة التحكم في الوصول

## 1. الملخص التنفيذي

تحدد هذه السياسة متطلبات التحكم في الوصول لدى الجهة.

## 2. بنود السياسة

| # | البند | مرجع الضابط | المالك |
|---|---|---|---|
| 1 | يُمنح الوصول وفق الحد الأدنى من الصلاحيات | ECC 2-2-1 | رئيس الأمن السيبراني |
| 2 | يتطلب الوصول العالي مصادقة متعددة العوامل | ECC 2-2-3 | مدير إدارة الهويات |

## 3. الأدوار والمسؤوليات

| الدور | المسؤولية |
|---|---|
| مالكو الأنظمة | مراجعة الصلاحيات ربع سنوياً |
"""

AUDIT_EN = """# Cybersecurity Audit Report

## 1. Scope and Methodology

Interviews and evidence sampling against NCA ECC.

## 2. Findings

| # | Finding | Severity | Control Reference |
|---|---|---|---|
| 1 | Privileged accounts lack MFA | High | ECC 2-2-3 |
| 2 | Asset inventory incomplete | Medium | ECC 2-1-1 |
"""

RISK_EN = """## Scenario Description

Ransomware attack against the core database.

## Risk Register

| # | Risk | Likelihood | Impact | Owner |
|---|---|---|---|---|
| 1 | Ransomware encrypts core database | High | Critical | CISO |
| 2 | Backup failure delays recovery | Medium | High | IT Operations Manager |

## Treatment Plan

| # | Treatment | Owner |
|---|---|---|
| 1 | Deploy immutable backups | IT Operations Manager |

## Risk Summary

Residual risk is Medium after treatment.
"""

STRATEGY_MARKERS = (
    'Strategic Pillars', 'Implementation Roadmap', 'Vision & Objectives',
    'الركائز الاستراتيجية', 'خارطة الطريق التنفيذية', 'الرؤية والأهداف',
)


def _norm(text):
    text = unicodedata.normalize('NFKC', text or '')
    return re.sub(r'[\s​‎‏ـ|*#`]+', '', text)


def _docx_text(data):
    import docx
    doc = docx.Document(io.BytesIO(data))
    parts = [p.text for p in doc.paragraphs]
    for tbl in doc.tables:
        for row in tbl.rows:
            parts.extend(c.text for c in row.cells)
    return ' '.join(parts)


def _pdf_text(data):
    import fitz
    return ' '.join(p.get_text() for p in fitz.open(stream=data, filetype='pdf'))


class HelperTests(unittest.TestCase):

    def test_generic_types_keep_their_document_type(self):
        for t in ('policy', 'audit', 'procedure', 'derived_report'):
            self.assertEqual(app_mod._rel33_export_document_type(t), t)
        # Unchanged mappings.
        self.assertEqual(app_mod._rel33_export_document_type('risk'), 'risk')
        self.assertEqual(
            app_mod._rel33_export_document_type('gap_assessment'),
            'gap_assessment')
        self.assertEqual(
            app_mod._rel33_export_document_type('strategy'), 'strategy')
        self.assertEqual(app_mod._rel33_export_document_type(''), 'strategy')

    def test_async_forwarder_no_longer_resolves_policy_to_strategy(self):
        for t in ('policy', 'audit', 'procedure', 'derived_report'):
            data = {'artifact_type': t,
                    'document_type': app_mod._rel33_export_document_type(t)}
            self.assertEqual(
                app_mod._rel33_normalize_export_artifact_type(data), t)

    def test_strategy_exporter_does_not_own_generic_types(self):
        for domain in ('Cyber Security', 'Data Management',
                       'Enterprise Risk Management'):
            for lang in ('ar', 'en'):
                for t in ('policy', 'audit', 'procedure', 'derived_report'):
                    self.assertFalse(
                        app_mod._rel36_export_authoritative(domain, lang, t),
                        (domain, lang, t))
                # Strategy routing is unchanged.
                self.assertTrue(
                    app_mod._rel36_export_authoritative(
                        domain, lang, 'strategy'), (domain, lang))

    def test_generic_toc_entries(self):
        self.assertEqual(
            app_mod._generic_toc_entries(POLICY_EN),
            [('1', 'Executive Summary'), ('2', 'Policy Statements'),
             ('3', 'Roles and Responsibilities')])
        self.assertEqual(
            app_mod._generic_toc_entries(POLICY_AR),
            [('1', 'الملخص التنفيذي'), ('2', 'بنود السياسة'),
             ('3', 'الأدوار والمسؤوليات')])
        self.assertEqual(
            app_mod._generic_toc_entries('## **Scope** ##\n### sub\n'),
            [('1', 'Scope')])
        for empty in ('', None, 'plain text', '# Only a title\n\ntext'):
            self.assertEqual(app_mod._generic_toc_entries(empty), [])

    def test_leading_title_is_redundant(self):
        f = app_mod._leading_title_is_redundant
        self.assertFalse(f(POLICY_EN, 'Policy Document'))
        self.assertFalse(f(POLICY_AR, 'وثيقة سياسة'))
        self.assertTrue(f('# Policy Document\n\ntext', 'Policy Document'))
        self.assertTrue(f('# policy-document\n\ntext', 'Policy Document'))
        self.assertTrue(f('## No H1 here\n', 'Policy Document'))
        self.assertTrue(f('', 'Policy Document'))

    def test_split_risk_markdown_keeps_every_section(self):
        secs = _split_risk_markdown(RISK_EN)
        reg = secs.get('register', '')
        # "Scenario Description" has no risk keyword -> its own key.
        self.assertIn('Ransomware attack against the core database',
                      ' '.join(secs.values()))
        # "Risk Register" and "Risk Summary" both classify to ``register``;
        # the register table must survive the later section.
        self.assertIn('Ransomware encrypts core database', reg)
        self.assertIn('Backup failure delays recovery', reg)
        self.assertIn('Residual risk is Medium', reg)
        self.assertLess(reg.index('Ransomware encrypts'),
                        reg.index('Residual risk is Medium'))
        self.assertIn('Deploy immutable backups', secs.get('treatments', ''))

    def test_split_risk_markdown_single_sections_unchanged(self):
        md = '## Risk Register\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n## Treatment Plan\n\nx\n'
        secs = _split_risk_markdown(md)
        self.assertEqual(
            secs['register'], '## Risk Register\n\n| a | b |\n|---|---|\n| 1 | 2 |')
        self.assertEqual(secs['treatments'], '## Treatment Plan\n\nx')
        self.assertEqual(_split_risk_markdown(''), {})


class TemplatePayloadTests(unittest.TestCase):

    def test_export_payload_omits_strategy_id_for_generic_types(self):
        src = (ROOT / 'templates' / 'domain.html').read_text(encoding='utf-8')
        self.assertNotIn(
            'strategy_id:window._lastStrategyId||window._currentArtifactId||null,',
            src)
        self.assertEqual(
            src.count('strategy_id:(_isGenericExportType('
                      'window._currentArtifactType)?null:'), 2)
        m = re.search(r"function _isGenericExportType\(t\)\{return \[([^\]]+)\]",
                      src)
        self.assertIsNotNone(m)
        listed = set(re.findall(r"'([a-z_]+)'", m.group(1)))
        self.assertEqual(
            listed, {'policy', 'audit', 'risk', 'procedure', 'derived_report'})


class RouteExportTests(unittest.TestCase):
    """Export through the same routes and payload shape the UI uses."""

    @classmethod
    def setUpClass(cls):
        os.environ['TESTING'] = '1'  # export rate limiter off
        cls.client = app_mod.app.test_client()
        with cls.client.session_transaction() as s:
            s['user_id'] = 1
            s['username'] = 'admin'
            s['role'] = 'admin'
            s['csrf_token'] = 'tok'
        cls.h = {'X-CSRFToken': 'tok'}

    def _export(self, kind, artifact_type, lang, content, doc_type,
                domain='Cyber Security', extra=None):
        payload = {
            'content': content, 'filename': 'doc', 'language': lang,
            'org_name': 'Test Org', 'sector': 'Government',
            'doc_type': doc_type, 'domain': domain,
            'selected_frameworks': ['NCA ECC'], 'artifact_id': None,
            'strategy_id': None, 'artifact_type': artifact_type,
            'generation_mode': 'drafting',
        }
        payload.update(extra or {})
        r = self.client.post(
            f'/api/generate-{kind}-async', json=payload, headers=self.h)
        body = r.get_json(silent=True) or {}
        self.assertEqual(r.status_code, 200, body)
        tid = body.get('task_id')
        self.assertTrue(tid, body)
        status = {}
        for _ in range(240):
            status = self.client.get(
                f'/api/export-status/{tid}').get_json(silent=True) or {}
            if status.get('status') in ('done', 'error'):
                break
            time.sleep(0.25)
        self.assertEqual(status.get('status'), 'done', status)
        d = self.client.get(f'/api/export-download/{tid}')
        self.assertEqual(d.status_code, 200)
        return d.data

    def _assert_document(self, text, source, lang, kind):
        n = _norm(text)
        src_n = _norm(source)
        for marker in STRATEGY_MARKERS:
            if _norm(marker) not in src_n:
                self.assertNotIn(_norm(marker), n,
                                 f'strategy section injected: {marker}')
        wanted = []
        for line in source.splitlines():
            line = line.strip()
            if line.startswith('|') and not set(line) <= set('|-: '):
                wanted += [c.strip() for c in line.strip('|').split('|')
                           if len(c.strip()) >= 4]
            elif line.startswith('#'):
                wanted.append(re.sub(r'^#+\s*(\d+[\.\)]\s*)?', '', line))
        if kind == 'pdf' and lang == 'ar':
            # Shaped Arabic glyphs do not round-trip through text
            # extraction; check the Latin tokens (control references).
            wanted = [w for w in wanted if re.fullmatch(r'[\x00-\x7f]+', w)]
        missing = [w for w in wanted if _norm(w) not in n]
        self.assertEqual(missing, [], f'missing from export: {missing[:5]}')

    def test_policy_and_audit_docx(self):
        for atype, lang, src, label in (
                ('policy', 'en', POLICY_EN, 'Policy Document'),
                ('policy', 'ar', POLICY_AR, 'وثيقة سياسة'),
                ('audit', 'en', AUDIT_EN, 'Audit Report')):
            with self.subTest(atype=atype, lang=lang):
                data = self._export('docx', atype, lang, src, label)
                self.assertTrue(data.startswith(b'PK'))
                self._assert_document(_docx_text(data), src, lang, 'docx')

    def test_policy_and_audit_pdf(self):
        for atype, lang, src, label in (
                ('policy', 'en', POLICY_EN, 'Policy Document'),
                ('policy', 'ar', POLICY_AR, 'وثيقة سياسة'),
                ('audit', 'en', AUDIT_EN, 'Audit Report')):
            with self.subTest(atype=atype, lang=lang):
                data = self._export('pdf', atype, lang, src, label)
                self.assertTrue(data.startswith(b'%PDF'))
                self._assert_document(_pdf_text(data), src, lang, 'pdf')

    def test_english_risk_and_derived_report(self):
        for atype, label, src in (
                ('risk', 'Risk Analysis', RISK_EN),
                ('derived_report', 'Risk Appetite Statement',
                 '# Risk Appetite Statement\n\n' + RISK_EN)):
            for kind in ('docx', 'pdf'):
                with self.subTest(atype=atype, kind=kind):
                    data = self._export(kind, atype, 'en', src, label)
                    text = _docx_text(data) if kind == 'docx' else _pdf_text(data)
                    self._assert_document(text, src, 'en', kind)

    def test_contents_page_lists_the_documents_own_sections(self):
        data = self._export('docx', 'policy', 'en', POLICY_EN, 'Policy Document')
        import docx
        paras = [p.text.strip() for p in
                 docx.Document(io.BytesIO(data)).paragraphs if p.text.strip()]
        i = paras.index('Contents')
        toc = [re.sub(r'^\d+\s+', '', p) for p in paras[i + 1:i + 4]]
        self.assertEqual(
            toc, ['Executive Summary', 'Policy Statements',
                  'Roles and Responsibilities'])

    def test_pdf_table_cells_have_no_zero_width_space_boxes(self):
        data = self._export('pdf', 'audit', 'en', AUDIT_EN, 'Audit Report')
        text = _pdf_text(data)
        self.assertIn('ECC 2-2-3', text)
        self.assertNotIn('​', text)
        self.assertNotRegex(text, r'ECC 2-\S2-\S3')

    def test_sync_routes_with_export_evidence_gate_enabled(self):
        # CI sets REL2_SKIP_EXPORT_EVIDENCE; production does not. With the
        # gate live, the strategy byte-evidence check must not be applied to
        # an Arabic cyber policy on the synchronous routes either.
        saved = os.environ.pop('REL2_SKIP_EXPORT_EVIDENCE', None)
        try:
            for kind, magic, reader in (('docx', b'PK', _docx_text),
                                        ('pdf', b'%PDF', _pdf_text)):
                for lang, src, label in (('ar', POLICY_AR, 'وثيقة سياسة'),
                                         ('en', POLICY_EN, 'Policy Document')):
                    with self.subTest(kind=kind, lang=lang):
                        r = self.client.post(
                            f'/api/generate-{kind}',
                            json={'content': src, 'filename': 'p',
                                  'language': lang, 'org_name': 'Test Org',
                                  'doc_type': label,
                                  'domain': 'Cyber Security',
                                  'artifact_type': 'policy',
                                  'selected_frameworks': ['NCA ECC']},
                            headers=self.h)
                        self.assertEqual(
                            r.status_code, 200, r.data[:300])
                        self.assertTrue(r.data.startswith(magic))
                        self._assert_document(reader(r.data), src, lang, kind)
        finally:
            if saved is not None:
                os.environ['REL2_SKIP_EXPORT_EVIDENCE'] = saved

    def test_ui_payload_with_stale_strategy_id_is_still_refused(self):
        # The server keeps refusing a strategy_id on a non-strategy export;
        # the fix is that the UI no longer sends one.
        r = self.client.post(
            '/api/generate-docx-async',
            json={'content': POLICY_EN, 'filename': 'p', 'language': 'en',
                  'doc_type': 'Policy Document', 'domain': 'Cyber Security',
                  'artifact_type': 'policy', 'artifact_id': 1,
                  'strategy_id': 1},
            headers=self.h)
        self.assertEqual(r.status_code, 422)
        self.assertIn('saved_reference_namespace_conflict',
                      r.get_data(as_text=True))


class OwnershipLookupTests(unittest.TestCase):
    """A policy/audit/risk id must be checked in its own table.

    Found on the staging service: exporting the user's own policy as PDF
    returned "artifact not owned by current user" because the id was looked
    up in ``strategies``, where the same number belonged to another user's
    strategy.
    """

    ID = 7001

    @classmethod
    def setUpClass(cls):
        os.environ['TESTING'] = '1'
        con = app_mod.get_db_direct()
        for name in ('owner_a', 'owner_b'):
            con.execute(
                'INSERT OR IGNORE INTO users (username, email, password_hash, role) '
                "VALUES (?, ?, 'x', 'user')", (name, f'{name}@example.test'))
        con.commit()
        cls.a = con.execute(
            "SELECT id FROM users WHERE username='owner_a'").fetchone()[0]
        cls.b = con.execute(
            "SELECT id FROM users WHERE username='owner_b'").fetchone()[0]
        # Same id in every table. B owns the strategy; A owns the documents.
        con.execute(
            'INSERT OR REPLACE INTO strategies (id, user_id, domain, language) '
            "VALUES (?, ?, 'Cyber Security', 'en')", (cls.ID, cls.b))
        con.execute(
            'INSERT OR REPLACE INTO policies (id, user_id, domain, policy_name, '
            "content, language) VALUES (?, ?, 'Cyber Security', 'P', ?, 'en')",
            (cls.ID, cls.a, POLICY_EN))
        con.execute(
            'INSERT OR REPLACE INTO audits (id, user_id, domain, content, language) '
            "VALUES (?, ?, 'Cyber Security', ?, 'en')", (cls.ID, cls.a, AUDIT_EN))
        con.execute(
            'INSERT OR REPLACE INTO risks (id, user_id, domain, analysis, language) '
            "VALUES (?, ?, 'Cyber Security', ?, 'en')", (cls.ID, cls.a, RISK_EN))
        # A document that really is someone else's.
        con.execute(
            'INSERT OR REPLACE INTO policies (id, user_id, domain, policy_name, '
            "content, language) VALUES (?, ?, 'Cyber Security', 'P', ?, 'en')",
            (cls.ID + 1, cls.b, POLICY_EN))
        con.commit()
        con.close()
        cls.client = app_mod.app.test_client()
        with cls.client.session_transaction() as s:
            s['user_id'] = cls.a
            s['username'] = 'owner_a'
            s['role'] = 'user'
            s['csrf_token'] = 'tok'
        cls.h = {'X-CSRFToken': 'tok'}

    def _start(self, kind, atype, aid, content, label):
        return self.client.post(
            f'/api/generate-{kind}-async',
            json={'content': content, 'filename': 'd', 'language': 'en',
                  'org_name': 'Test Org', 'doc_type': label,
                  'domain': 'Cyber Security', 'artifact_type': atype,
                  'artifact_id': aid, 'strategy_id': None,
                  'selected_frameworks': ['NCA ECC'],
                  'generation_mode': 'drafting'},
            headers=self.h)

    def _finish(self, r):
        body = r.get_json(silent=True) or {}
        self.assertEqual(r.status_code, 200, body)
        tid = body['task_id']
        status = {}
        for _ in range(240):
            status = self.client.get(
                f'/api/export-status/{tid}').get_json(silent=True) or {}
            if status.get('status') in ('done', 'error'):
                break
            time.sleep(0.25)
        self.assertEqual(status.get('status'), 'done', status)
        return self.client.get(f'/api/export-download/{tid}').data

    def test_own_document_exports_when_a_foreign_strategy_shares_its_id(self):
        for atype, content, label in (('policy', POLICY_EN, 'Policy Document'),
                                      ('audit', AUDIT_EN, 'Audit Report'),
                                      ('risk', RISK_EN, 'Risk Analysis')):
            for kind, reader in (('pdf', _pdf_text), ('docx', _docx_text)):
                with self.subTest(atype=atype, kind=kind):
                    data = self._finish(
                        self._start(kind, atype, self.ID, content, label))
                    text = _norm(reader(data))
                    for marker in STRATEGY_MARKERS:
                        self.assertNotIn(_norm(marker), text)
                    first_cell = {'policy': 'Access follows least privilege',
                                  'audit': 'Privileged accounts lack MFA',
                                  'risk': 'Ransomware encrypts core database'}
                    self.assertIn(_norm(first_cell[atype]), text)

    def test_someone_elses_policy_is_refused(self):
        r = self._start('pdf', 'policy', self.ID + 1, POLICY_EN,
                        'Policy Document')
        self.assertEqual(r.status_code, 403, r.get_data(as_text=True)[:200])
        self.assertIn('cross_user_export_denied', r.get_data(as_text=True))

    def test_someone_elses_strategy_is_still_refused(self):
        r = self._start('pdf', 'strategy', self.ID, POLICY_EN,
                        'Strategy Document')
        self.assertEqual(r.status_code, 403, r.get_data(as_text=True)[:200])

    def test_lookup_does_not_forward_a_strategy_id_for_other_types(self):
        with app_mod.app.test_request_context('/'):
            from flask import session
            session['user_id'] = self.a
            for atype in ('policy', 'audit', 'risk', 'procedure',
                          'derived_report'):
                ctx, denied = app_mod._rel36_11_bind_saved_export_lookup(
                    {'artifact_id': self.ID}, route='t', export_type='pdf',
                    domain='Cyber Security', lang='en', artifact_type=atype,
                    artifact_id=self.ID)
                self.assertIsNone(denied, atype)
                self.assertIsNone(ctx['strategy_id'], atype)


if __name__ == '__main__':
    unittest.main()
