"""An export started from "My documents" follows the saved strategy.

Seen on staging: the history viewer sends only content + record id, so the
export was refused with "Missing or unsupported strategy domain for PDF
export." and nothing carried the frameworks the user had selected."""
import json
import os

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault('OPENAI_API_KEY', '')

import pytest

import app as app_module

ISO_NIST = ['NIST CSF 2.0 (Cybersecurity Framework)', 'ISO 27001:2022 (ISMS)']
CONTENT = ('## 1. الرؤية والأهداف الاستراتيجية\n\n'
           '| # | الهدف الاستراتيجي | المستهدف | المبرر | الإطار الزمني |\n'
           '|---|---|---|---|---|\n'
           '| 2 | تحقيق المواءمة مع الأطر المختارة والامتثال لها: '
           'NIST CSF 2.0 / ISO 27001:2022 | 90% | مواءمة | 18 شهر |\n')


@pytest.fixture()
def saved(monkeypatch):
    """One user, two saved strategies (with and without stored frameworks)."""
    with app_module.app.app_context():
        conn = app_module.get_db()
        cols = [r[1] for r in conn.execute('PRAGMA table_info(strategies)')]
        assert 'selected_frameworks' in cols, 'column is created at start-up'
        uid = conn.execute(
            "SELECT id FROM users ORDER BY id LIMIT 1").fetchone()[0]
        ids = []
        for stored in (json.dumps(ISO_NIST), None):
            cur = conn.execute(
                'INSERT INTO strategies (user_id, domain, org_name, sector, '
                'content, language, document_title, generation_mode, '
                'selected_frameworks) VALUES (?,?,?,?,?,?,?,?,?)',
                (uid, 'Cyber Security', 'منظمتي', 'حكومي', CONTENT, 'ar',
                 'Strategy', 'drafting', stored))
            ids.append(cur.lastrowid)
        conn.commit()
    yield uid, ids
    with app_module.app.app_context():
        conn = app_module.get_db()
        conn.execute('DELETE FROM strategies WHERE id IN (?, ?)', ids)
        conn.commit()


def _fill(uid, payload):
    with app_module.app.test_request_context('/'):
        from flask import session
        session['user_id'] = uid
        return app_module._fill_saved_strategy_export_context(payload)


def test_viewer_payload_gets_domain_mode_and_stored_frameworks(saved):
    uid, (with_fw, _legacy) = saved
    out = _fill(uid, {'content': CONTENT, 'artifact_type': 'strategy',
                      'artifact_id': with_fw, 'generation_mode': 'consulting'})
    assert out['domain'] == 'Cyber Security'
    assert out['org_name'] == 'منظمتي' and out['sector'] == 'حكومي'
    assert out['generation_mode'] == 'drafting'
    assert out['selected_frameworks'] == ISO_NIST


def test_record_saved_before_the_column_recovers_the_selection(saved):
    uid, (_with_fw, legacy) = saved
    out = _fill(uid, {'content': CONTENT, 'artifact_type': 'strategy',
                      'artifact_id': legacy})
    assert out['selected_frameworks'] == ['NIST CSF 2.0', 'ISO 27001:2022']
    from release_engine_v3 import framework_control_maps as fcm
    assert fcm.iso27001_selected('cyber', out['selected_frameworks'])
    assert fcm.nist_csf_selected('cyber', out['selected_frameworks'])


def test_request_values_win_and_other_users_records_are_not_read(saved):
    uid, (with_fw, _legacy) = saved
    sent = {'artifact_type': 'strategy', 'artifact_id': with_fw,
            'domain': 'Data Management',
            'selected_frameworks': ['PDPL']}
    out = _fill(uid, dict(sent))
    assert out['domain'] == 'Data Management'
    assert out['selected_frameworks'] == ['PDPL']
    other = _fill(uid + 9999, {'artifact_type': 'strategy',
                               'artifact_id': with_fw})
    assert 'domain' not in other and 'selected_frameworks' not in other


def test_non_strategy_and_missing_id_are_left_alone(saved):
    uid, (with_fw, _legacy) = saved
    p1 = {'artifact_type': 'policy', 'artifact_id': with_fw}
    assert _fill(uid, dict(p1)) == p1
    p2 = {'artifact_type': 'strategy', 'content': 'x'}
    assert _fill(uid, dict(p2)) == p2


def test_viewer_copy_names_the_selection_and_repairs_tables(saved):
    uid, (with_fw, _legacy) = saved
    canonical = (
        '### الهوية وحماية البيانات — NCA DCC\n\n'
        '| # | المؤشر | صيغة الاحتساب | مصدر البيانات |\n'
        '|---|---|---|---|\n\n'
        '| 4 | نسبة الامتثال لضوابط NCA ECC وNCA DCC | a / b | منصة |\n')
    with app_module.app.app_context():
        row = app_module.get_db().execute(
            'SELECT * FROM strategies WHERE id = ?', (with_fw,)).fetchone()
        shown = app_module._strategy_display_content(canonical, row)
    assert 'NCA' not in shown
    assert 'NIST CSF 2.0 / ISO 27001:2022' in shown
    assert '|---|---|---|---|\n| 4 |' in shown
    # the text echoed back for export is not what this helper returns
    assert 'NCA ECC' in canonical
