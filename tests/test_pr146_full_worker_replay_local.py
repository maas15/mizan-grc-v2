"""Replay the actual Flask queue, worker, SQLite, History and export handlers offline."""
import io
import json
import re
import secrets
import socket
import sqlite3
import threading
import unicodedata

import pytest

from tests.fixtures.pr146_provider_strategy import SELECTED_FRAMEWORKS
from tests.test_pr146_arabic_source_preservation import (
    _bounded_maturity_reply, _contract_context, _environment_additions,
    _structural_confidence_fixture, _structural_sections, _structured_environment_reply,
)

CONVERGENCE_CASES = {'dcc_pillar_kpi_convergence', 'dcc_pillar_kpi_convergence_rejected'}
COMBINED = CONVERGENCE_CASES | {'dcc_pillar_kpi', 'dcc_pillar_kpi_rejected', 'dcc_pillar_kpi_stale'}
REPEATED_KPI_CASE = 'fresh_kpi_conflict_repeated_measure_recovered'
FRESH_KPI_CASES = {'fresh_kpi_conflict_corrected', 'fresh_kpi_conflict_refused', REPEATED_KPI_CASE}
COMBINED_LATE_CASES = {'combined_late_pass', 'combined_late_bad_objective',
                       'combined_late_bad_risk', 'combined_late_bad_ccc'}
LIVE_SHAPE_GAP_CASES = {'live_shape_gap_verification', 'live_shape_gap_recovered',
                       'live_shape_gap_unbound'} | COMBINED_LATE_CASES
PENDING_ENCRYPTION_GAP = 'التحقق من نطاق تغطية التشفير وإدارة المفاتيح'
PENDING_ENCRYPTION_RECOVERY = 'مطابقة نطاق التشفير مع سجل الأنظمة'
LIVE_SHAPE_POSITIVE_CASES = LIVE_SHAPE_GAP_CASES - {'live_shape_gap_unbound'}
PENDING_ENCRYPTION_CHECK = ('ما الأنظمة التي يشملها التشفير المبلّغ عنه؟ قارن جرد الأنظمة '
                            'بإعدادات التشفير وسجلاته لتحديد الأنظمة المشمولة.')
FRESH_GAP_CASES = {'fresh_gap_intake_repaired', 'fresh_gap_intake_refused'} | LIVE_SHAPE_GAP_CASES
GUIDE_CASES = COMBINED | {'kpi_guide_id_only', 'fresh_kpi_conflict_corrected', REPEATED_KPI_CASE}
STAGED_MATURITY = {'fourth_pillar_and_maturity', 'fourth_pillar_maturity_unbound',
                   'fourth_pillar_maturity_corrected'}
FOURTH_PILLAR_CASES = STAGED_MATURITY | {'fourth_pillar_refused'}
CLASSIFICATION_COLLISION_CASES = {'classification_collision_resolved',
                                  'classification_collision_refused'}
JOINT_VISION_CASE = 'bounded_foundation_joint_objective_repair'
DCC_SLOT_CASE = 'bounded_foundation_joint_dcc_slot_retry'
JOINT_VISION_CASES = {JOINT_VISION_CASE, DCC_SLOT_CASE}
BASE_FOUNDATION_CASES = {'bounded_foundation', 'expanded_objective_coverage'} | JOINT_VISION_CASES
STAGED_FOUNDATION_CASES = STAGED_MATURITY | BASE_FOUNDATION_CASES | CLASSIFICATION_COLLISION_CASES
EXPANDED_OBJECTIVE = 'رفع جاهزية الموردين لخدمات غيم-73 الحرجة'
EXPANDED_OBJECTIVE_ROW = (
    '| 9 | ' + EXPANDED_OBJECTIVE
    + ' | ≥ 90% من عقود الخدمات الحرجة المقيمة وفق سجلات غيم-73 | '
    'توثيق أهلية الموردين المتصلين بالخدمات الحرجة للجهة | 12 شهراً |')

ORDER = ('vision','pillars','environment','gaps','roadmap','kpis','confidence')
MISSING_SECTIONS = {f'unrecoverable_{section}': section for section in ORDER}
CASES = {
    'clean': None,
    **dict.fromkeys(BASE_FOUNDATION_CASES),
    'structured_pillars_refused': None,
    'fourth_pillar_and_maturity': None,
    'fourth_pillar_refused': None,
    'fourth_pillar_maturity_unbound': None,
    'fourth_pillar_maturity_corrected': None,
    **dict.fromkeys(CLASSIFICATION_COLLISION_CASES),
    'environment_json_retry': None,
    'environment_json_rejected': None,
    'coverage_delta': None,
    'coverage_delta_rejected': None,
    'objective_scope': None,
    'objective_scope_rejected': None,
    'kpi_guide_id_only': None,
    **dict.fromkeys(COMBINED | FRESH_KPI_CASES | LIVE_SHAPE_GAP_CASES | MISSING_SECTIONS.keys()),
    'fresh_gap_intake_repaired': 'الحالة الحالية غير محددة',
    'fresh_gap_intake_refused': 'نطاق تغطية التشفير غير محدد',
    'bare': 'غير محدد',
    'generic': 'الحالة الحالية غير محددة',
    'documented': 'موقع إقامة البيانات غير محدد في عقد المزود الذي خضع للمراجعة ضمن التقييم.',
    'wrapped': '(حالة التحقق: غير محددة)',
    'trailing_fact': 'حالة التحقق غير محددة؛ يتولى فريق الحماية مراجعة نتائج سجل التسرب.',
    'mixed': 'الحالة الحالية غير محددة',
    'substantive_unknown': 'نطاق تغطية التشفير غير محدد',
    'required_owner': 'المالك: غير محدد',
    'ambiguous_wrap': '(حالة التحقق: غير محددة]؛ يتولى فريق الحماية مراجعة السجل.',
}


def folded(text):
    return ''.join(c for c in unicodedata.normalize('NFKC', text).casefold() if c.isalnum())

@pytest.fixture
def replay_app(monkeypatch, tmp_path):
    def deny(*args, **kwargs):
        raise AssertionError('network/provider path is forbidden in offline replay')
    monkeypatch.setattr(socket.socket, 'connect', deny)
    monkeypatch.setattr(socket, 'create_connection', deny)
    for key in ('OPENAI_API_KEY','ANTHROPIC_API_KEY','GOOGLE_API_KEY','GROQ_API_KEY','GEMINI_API_KEY','DEEPSEEK_API_KEY'):
        monkeypatch.setenv(key,'')
    monkeypatch.setenv('PYTHON_DOTENV_DISABLED','1')
    monkeypatch.delenv('REL2_SKIP_EXPORT_EVIDENCE', raising=False)
    monkeypatch.setenv('ADMIN_PASSWORD',secrets.token_urlsafe(32))
    monkeypatch.setenv('SECRET_KEY',secrets.token_urlsafe(32))
    monkeypatch.setenv('DATABASE_PATH',str(tmp_path/'mizan.db'))
    monkeypatch.setenv('DATABASE_URL','sqlite:///'+str(tmp_path/'mizan.db'))
    import app as app
    import requests
    monkeypatch.setattr(requests.sessions.Session,'request',deny)
    monkeypatch.setattr(app.config,'DB_PATH',str(tmp_path/'mizan.db'))
    app.init_db()
    with sqlite3.connect(app.config.DB_PATH) as conn:
        conn.execute("insert into users(id,username,password_hash,role) values (67,'fixture-maas','not-a-real-password','user')")
    monkeypatch.setattr(app,'get_ai_provider',lambda *a,**k:'offline-fixture')
    monkeypatch.setattr(app,'get_sector_intelligence',lambda *a,**k:'')
    monkeypatch.setattr(app,'diagnose_org_gaps',lambda *a,**k:None)
    monkeypatch.setattr(app,'_get_org_memory_context',lambda *a,**k:'')
    return app

def queued_post(app, client, monkeypatch, url, payload, csrf):
    jobs=[]
    class Deferred:
        def __init__(self,target,args=(),kwargs=None,daemon=None):
            jobs.append((target,args,kwargs or {}))
        def start(self):
            pass
    with monkeypatch.context() as m:
        m.setattr(threading,'Thread',Deferred)
        response=client.post(url,json=payload,headers={'X-CSRFToken':csrf})
    if jobs:
        assert len(jobs)==1
        fn,args,kwargs=jobs[0]
        fn(*args,**kwargs)
    return response

def provider_fixture(case, partial):
    from release_engine_v3.pr146_gap_placeholders import _source_units
    sections=_structural_sections()
    sections['roadmap'] = sections['roadmap'].replace(' | سجل إقامة البيانات السحابية غيم-73 مع', ' | سجل تصنيف البيانات وإقامة البيانات السحابية غيم-73 مع')
    if 'تصنيف البيانات' not in sections['roadmap']:
        lines = sections['roadmap'].splitlines()
        i = next(i for i,x in enumerate(lines) if x.startswith('| المرحلة') and 'سجل إقامة البيانات السحابية' in x)
        row = lines[i].split('|'); row[5] = row[5].rstrip() + ' مع إثبات تصنيف البيانات الحساسة '; lines[i]='|'.join(row)
        sections['roadmap']='\n'.join(lines)
    sections['kpis'] += ('\n\n### مؤشرات المخاطر الرئيسية (KRIs)\n\n'
                      '| # | مؤشر المخاطر (KRI) | الحد الأعلى المقبول | مصدر القياس | الإطار الزمني |\n'
                      '|---|---|---|---|---|\n'
                      '| 1 | تأخر استجابة الحوادث | ≤ 4 ساعات | سجل SOC | شهري |\n')
    if case in GUIDE_CASES:
        sections['kpis'] = sections['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
    t = sections['traceability'].splitlines()
    for i,line in enumerate(t):
        if line.startswith('|') and 'حماية البيانات أثناء النقل والتخزين' in line:
            row=line.split('|'); row[-2]=row[-2].rstrip()+' مع مراجعة سياسة حماية البيانات ';t[i]='|'.join(row)
    sections['traceability']='\n'.join(t)
    parts=_environment_additions().split('\n\n')
    sections['environment']+='\n\n'+'\n\n'.join(parts if not partial else parts[:2])
    sections['confidence']=_structural_confidence_fixture(trajectory=not partial or case in LIVE_SHAPE_GAP_CASES)
    if case in LIVE_SHAPE_GAP_CASES:
        for start in ('تربط الحوكمة قرارات المالك', 'تربط برامج الكشف والثغرات'):
            i = sections['pillars'].index(start)
            e = sections['pillars'].index('\n', i)
            sections['pillars'] = (sections['pillars'][:e] +
                ' ويحتفظ مالك هذا المسار بسجل اعتماد مستقل يراجعه فريق الجهة كل دورة.' +
                sections['pillars'][e:])
    gap=sections['gaps']
    unit,at,_=next((u,o,b) for u,o,b in _source_units(gap) if b.get('gap_id')=='3' and b['field']=='description')
    repl=CASES[case]
    if case in {'generic','wrapped','substantive_unknown','fresh_gap_intake_repaired','fresh_gap_intake_refused'}:
        repl=unit.strip()+'؛ '+repl+'.'
    a=at+len(unit)-len(unit.lstrip())
    if repl is not None:
        sections['gaps']=gap[:a]+repl+gap[a+len(unit.strip()):]
    if case in LIVE_SHAPE_GAP_CASES:
        gap = sections['gaps']
        fields = {b['field']: (u, o) for u, o, b in _source_units(gap)
                  if b.get('gap_id') == '2' and b.get('schema') == 'gap_main'}
        if case == 'live_shape_gap_unbound':
            u, o = fields['description']
            sections['gaps'] = gap[:o] + ' نطاق تغطية التشفير غير محدد ' + gap[o+len(u):]
        else:
            name = fields['gap'][0].strip()
            replacements = {'gap': PENDING_ENCRYPTION_GAP, 'description': (
                'نطاق تغطية التشفير غير محدد'
                if case == 'live_shape_gap_recovered' or case in COMBINED_LATE_CASES
                else PENDING_ENCRYPTION_CHECK),
                            'status': 'بحاجة إلى تحقق'}
            for key in sorted(replacements, key=lambda k: fields[k][1], reverse=True):
                u, o = fields[key]
                gap = gap[:o] + ' ' + replacements[key] + ' ' + gap[o+len(u):]
            # Preserve the immutable row number and exact header/guide association.
            sections['gaps'] = gap.replace('دليل تطبيق الفجوة 2: ' + name,
                                           'دليل تطبيق الفجوة 2: ' + PENDING_ENCRYPTION_GAP, 1)
            assert name in sections['traceability']
            sections['traceability'] = sections['traceability'].replace(name, PENDING_ENCRYPTION_GAP)
    if case=='mixed':
        g=sections['gaps']
        u, o, _ = next((u,o,b) for u,o,b in _source_units(g) if b.get('gap_id')=='5' and b['field']=='description')
        sections['gaps']=g[:o]+' المالك: غير محدد '+g[o+len(u):]
    if case.startswith('coverage_delta') or case in COMBINED_LATE_CASES:
        vision = sections['vision'].splitlines()
        duplicate = next(i for i, line in enumerate(vision) if line.startswith('| 6 |'))
        vision[duplicate] = ('| 6 | رفع امتثال NCA CCC لعقود غيم-73 | '
                             '90% من عقود الخدمات تتضمن شروط التحقق من الامتثال | '
                             'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73 | 18 شهراً |')
        if case not in COMBINED_LATE_CASES:
            sections['vision'] = '\n'.join(vision)
        replacements = {
            'نسبة اعتماد حوكمة المسؤولية المشتركة للخدمات السحابية NCA CCC غيم-73':
                'نسبة اعتماد مراجعات الحوكمة التشغيلية غيم-73',
            'عدد الخدمات السحابية ذات مصفوفة مسؤولية مشتركة معتمدة / إجمالي الخدمات السحابية':
                'عدد الخدمات ذات حوكمة تشغيلية معتمدة / إجمالي الخدمات',
            'مصفوفة المسؤولية المشتركة غيم-73': 'سجل قرارات الحوكمة غيم-73',
            'نسبة مراجعة IAM MFA PAM لأدوار المستأجر السحابي NCA CCC غيم-73':
                'نسبة مراجعة IAM MFA PAM للحسابات المميزة داخل مقر الجهة غيم-73',
            'عدد الحسابات السحابية المميزة التي اجتازت اختبار أقل صلاحية وMFA / إجمالي الحسابات السحابية المميزة':
                'عدد الحسابات المميزة داخل مقر الجهة التي اجتازت اختبار أقل صلاحية وMFA / إجمالي الحسابات المميزة داخل مقر الجهة',
            'مراجعة أدوار المستأجر السحابي غيم-73': 'مراجعة الأدوار الداخلية غيم-73',
            'نسبة تصنيف النسخ وإقامة البيانات السحابية داخل المنطقة المعتمدة NCA CCC غيم-73':
                'نسبة تصنيف نسخ البيانات الحساسة غيم-73',
            'عدد النسخ السحابية الحساسة المصنفة داخل المنطقة المعتمدة / إجمالي النسخ السحابية الحساسة':
                'عدد النسخ الحساسة المصنفة / إجمالي النسخ الحساسة',
            'سجل إقامة البيانات السحابية غيم-73': 'سجل تصنيف النسخ الحساسة غيم-73',
        }
        for old, new in replacements.items():
            sections['kpis'] = sections['kpis'].replace(old, new)
        for old, new in replacements.items():
            sections['traceability'] = sections['traceability'].replace('| '+old+' |', '| '+new+' |')
    if case.startswith('objective_scope') or case in COMBINED_LATE_CASES:
        lines = sections['vision'].splitlines()
        index = next(i for i, line in enumerate(lines) if line.startswith('| 6 |'))
        if case not in COMBINED_LATE_CASES:
            lines[index] = ('| 6 | توحيد سجل الأصول الرقمية غيم-73 | '
                            'جرد 45 أصلاً في سجل الجهة | منع تضارب بيانات الجرد | 12 شهراً |')
        index = next(i for i, line in enumerate(lines) if line.startswith('| 2 |'))
        lines[index] = lines[index].replace('95% من الضوابط المختارة لها أدلة اختبار معتمدة',
                                            '95')
        if case in COMBINED_LATE_CASES:
            j = next(i for i, line in enumerate(lines) if line.startswith('| 3 |'))
            parts = lines[j].split('|')
            parts[3] = ' جاهزية مستدامة '
            lines[j] = '|'.join(parts)
        sections['vision'] = '\n'.join(lines)
    if case in COMBINED_LATE_CASES:
        from tests.test_pr146_objective_risk_late_contract import RISK, RISK_ID, TREATMENT, OWNER
        original_target = next(line for line in sections['vision'].splitlines() if line.startswith('| 2 |'))
        assert ' | 95 |' in original_target
        row = f'| {RISK_ID} | {RISK} | متوسط | عالٍ | {TREATMENT} | {OWNER} |'
        marker = '\n\n**مسار تطور النضج:'
        assert marker in sections['confidence']
        sections['confidence'] = sections['confidence'].replace(marker, '\n' + row + marker, 1)
    if case in COMBINED:
        vision = sections['vision'].splitlines()
        index = next(i for i, line in enumerate(vision) if line.startswith('| 8 |'))
        vision[index] = ('| 8 | رفع امتثال NCA CCC لعقود غيم-73 | '
                         '90% من عقود الخدمات تتضمن شروط التحقق من الامتثال | '
                         'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73 | 18 شهراً |')
        sections['vision'] = '\n'.join(vision)
        counter = iter(range(1, 5))
        original = re.sub(r'^### ', lambda m: f'### الركيزة {next(counter)}: ',
                          sections['pillars'], flags=re.M)
        sections['pillars'] = original.replace(
            '### الركيزة 3: الهوية وحماية البيانات', '### الركيزة 3: إدارة الوصول', 1)
        if case == 'dcc_pillar_kpi_stale' or case in CONVERGENCE_CASES:
            # Other pillars must pass the early, independent narrative
            # gate so only the failed-then-rebuilt pillar is at issue.
            for start in ('تربط الحوكمة قرارات المالك', 'تربط برامج الكشف والثغرات'):
                i = sections['pillars'].index(start)
                e = sections['pillars'].index('\n', i)
                sections['pillars'] = (sections['pillars'][:e] +
                    ' ويحتفظ مالك هذا المسار بسجل اعتماد مستقل يراجعه فريق الجهة كل دورة.' +
                    sections['pillars'][e:])
        from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
        from release_engine_v3.pr146_pillar_repair import third_pillar_repair_bounds
        assert set(provider_section_contract_defects('vision', sections['vision'])) == {
            'so_required_family_missing:data_protection_dcc', 'so_duplicate_family:framework_compliance'}
        assert third_pillar_repair_bounds(sections['pillars']) is not None
    omitted = set()
    if case in FRESH_GAP_CASES:
        omitted.add('gaps')
        if case == 'fresh_gap_intake_refused' or case in LIVE_SHAPE_GAP_CASES:
            # None of these three still-missing sections may call the provider
            # after the fresh gap table is refused on intake.
            omitted |= {'roadmap', 'kpis', 'confidence'}
    seed='\n\n[SECTION]\n\n'.join(re.sub(r'^##\s*(?:\d+\.\s*)?',f'## {i}. ',sections[key],count=1)
                                        for i,key in enumerate(ORDER,1)
                                        if key not in omitted and key != MISSING_SECTIONS.get(case)
                                        and (case not in FRESH_KPI_CASES or key != 'kpis'))
    matrix='\n\n'.join(line.strip('|').strip() for line in parts[-1].splitlines())
    return sections, seed, matrix


def assert_coverage_delta_export_cells(preview, binary, fmt, *, include_kpi=True,
                                       dcc_objective=False, pending_gap=False, multirow_scope=False,
                                       objective_prefix=None):
    """Require all repaired fields in their native table, row and column."""
    from release_engine_v3.rel32_compiler import _canonicalize_provider_tables
    from release_engine_v3.rel32_table_schema_binding import schema_header_labels, schema_keys
    schemas = {
        'strategic_objectives': ('objective', ('رفع امتثال NCA ECC', 'رفع التوعية والتدريب ضد التصيد')),
        'kpi_main': ('indicator', ('نسبة تطبيق MFA على الحسابات المميزة للمستأجر السحابي',)),
    }
    if objective_prefix:
        schemas['strategic_objectives'] = ('objective', (objective_prefix,))
    if dcc_objective:
        schemas['strategic_objectives'] = (
            'objective', ('رفع امتثال NCA ECC', 'رفع تغطية تصنيف البيانات الحساسة'))
    if multirow_scope:
        schemas['strategic_objectives'] = (
            'objective', ('رفع امتثال NCA ECC', 'تحسين كشف SOC SIEM'))
    if not include_kpi:
        schemas.pop('kpi_main')
    if pending_gap:
        schemas = {'gap_main': ('gap', (PENDING_ENCRYPTION_GAP,))}
    if fmt == 'pdf':
        from tests.test_pr146_final_artifact_acceptance import _actual_pdf_provider_tables, _pdf_cell_key
        # PDF emits pre-shaped Arabic visual lines; a whole-page substring
        # can reverse or interleave wrapped lines from different columns.
        tables = _actual_pdf_provider_tables(binary, schemas, preserve_percent=True)
        normalize = _pdf_cell_key
    else:
        from docx import Document
        document = Document(io.BytesIO(binary))
        tables = {
            schema: [[cell.text for cell in row.cells]
                     for table in document.tables
                     if [cell.text for cell in table.rows[0].cells] == schema_header_labels(schema, 'ar')
                     for row in table.rows[1:]]
            for schema in schemas
        }
        normalize = lambda value: value
    for schema, (identity, prefixes) in schemas.items():
        _, parsed, errors = _canonicalize_provider_tables(
            preview, schema, lang='ar', preserve_row_numbers=True)
        assert not errors, (schema, errors)
        keys = schema_keys(schema)
        label_column = keys.index(identity)
        for prefix in prefixes:
            matches = [row for _, row in parsed if row[identity].startswith(prefix)]
            assert len(matches) == 1, (schema, prefix, len(matches))
            expected = [matches[0][key] for key in keys]
            actual = [row for row in tables[schema]
                      if normalize(row[label_column]).startswith(normalize(prefix))]
            assert len(actual) == 1 and len(actual[0]) == len(expected), (fmt, schema, prefix)
            for key, received, wanted in zip(keys, actual[0], expected):
                assert normalize(received) == normalize(wanted), (fmt, schema, key, received, wanted)

@pytest.mark.parametrize('case,partial,should_save',[
    ('objective_scope',False,True),('objective_scope_rejected',False,False),
    ('coverage_delta',False,True),('coverage_delta_rejected',False,False),
    ('kpi_guide_id_only',False,True),
    ('fresh_kpi_conflict_corrected',False,True),('fresh_kpi_conflict_refused',False,False),
    (REPEATED_KPI_CASE,False,True),
    ('fresh_gap_intake_repaired',False,True),('fresh_gap_intake_refused',False,False),
    ('live_shape_gap_verification',True,True),('live_shape_gap_recovered',True,True),
    ('live_shape_gap_unbound',True,False),
    *((key, True, key == 'combined_late_pass') for key in sorted(COMBINED_LATE_CASES)),
    *((case, False, False) for case in MISSING_SECTIONS),
    ('dcc_pillar_kpi',False,True),('dcc_pillar_kpi_rejected',False,False),
    ('dcc_pillar_kpi_stale',False,True),
    ('dcc_pillar_kpi_convergence',False,True),
    ('dcc_pillar_kpi_convergence_rejected',False,False),
    ('environment_json_retry',True,True),('environment_json_rejected',True,False),
    (JOINT_VISION_CASE,False,True),(DCC_SLOT_CASE,False,True),('bounded_foundation',False,True),('expanded_objective_coverage',False,True),('structured_pillars_refused',False,False),('fourth_pillar_and_maturity',False,True),
    ('fourth_pillar_maturity_unbound',False,False),('fourth_pillar_maturity_corrected',False,True),
    ('fourth_pillar_refused',False,False),('classification_collision_resolved',False,True),
    ('classification_collision_refused',False,False),('clean',False,True),('request_target_drift',False,False),('bare',False,True),
    ('generic',True,True),('documented',False,True),
    ('wrapped',True,True),('substantive_unknown',False,False),('required_owner',False,False),
    ('trailing_fact',True,True),('mixed',False,False),('ambiguous_wrap',False,False),
])
def test_actual_async_worker_to_save_history_and_downloads(replay_app,monkeypatch,tmp_path,case,partial,should_save):
    app=replay_app
    sections,seed,matrix=provider_fixture(
        'clean' if case == 'request_target_drift' else case, partial)
    if case == 'expanded_objective_coverage':
        lines = sections['vision'].splitlines()
        i = next(i for i, line in enumerate(lines) if line.startswith('| 8 |'))
        lines.insert(i + 1, EXPANDED_OBJECTIVE_ROW)
        sections['vision'] = '\n'.join(lines)
    joint_seed = ''
    if case in JOINT_VISION_CASES:
        vision_lines = sections['vision'].splitlines()
        replacements = {
            6: ('| 6 | مراجعة العقود الحرجة لخدمات غيم-73 | '
                '90% من عقود الخدمات ضمن سجل المراجعة | توثيق الأدلة التعاقدية | 6 أشهر |'),
            8: ('| 8 | رفع امتثال NCA DCC غيم-73 | '
                '85% من ضوابط NCA DCC المنطبقة لها إثبات في سجل الاختبارات | '
                'ضبط نطاق أدلة حماية البيانات | 6 أشهر |'),
        }
        joint_seed = '\n'.join(next((row for n, row in replacements.items()
                                     if line.startswith(f'| {n} |')), line)
                               for line in vision_lines).replace(
            'متوسط MTTD للحوادث الحرجة ≤ 12 دقيقة', '≤ 12 دقيقة')
    calls=[]
    repair_rejections=[]
    def provider(prompt,*args,**kwargs):
        if not calls:
            calls.append('initial')
            assert 'اكتب الآن القسم الأول فقط' in prompt
            assert '## 2. الركائز الاستراتيجية' not in prompt
            assert 'العقد البنيوي للقسم' in prompt
            assert app._CANONICAL_SECTION_HEADINGS['ar']['kpis'] not in prompt
            if case in CLASSIFICATION_COLLISION_CASES or case in BASE_FOUNDATION_CASES | {'structured_pillars_refused'}:
                vision = joint_seed or sections['vision']
                if case == 'classification_collision_resolved':
                    vision = '**١) الرؤية والأهداف:**\n' + vision.split('\n', 1)[1]
                return (vision
                        + '\n<json_sync>{"risks": [{"name": "offline pre-save side effect probe"}]}</json_sync>')
            if case in FOURTH_PILLAR_CASES:
                pillars = sections['pillars']
                if case in FOURTH_PILLAR_CASES:
                    pillars = pillars.replace('### المرونة واستمرارية الأعمال',
                                              '### الجاهزية المؤسسية', 1)
                    assert pillars != sections['pillars']
                return ('\n\n[SECTION]\n\n'.join((sections['vision'], pillars))
                        + '\n<json_sync>{"risks": [{"name": "offline pre-save side effect probe"}]}</json_sync>')
            return seed
        if case in FOURTH_PILLAR_CASES and 'PILLAR_INTAKE_CODES' in prompt:
            assert 'pillar_required_title_missing:4' in prompt
            assert '### الركيزة 4: المرونة واستمرارية الأعمال' in prompt
            calls.append('fourth-pillar')
            if case == 'fourth_pillar_refused':
                return sections['pillars'].replace('### المرونة واستمرارية الأعمال',
                                                  '### الجاهزية المؤسسية', 1)
            return sections['pillars']
        if case in CLASSIFICATION_COLLISION_CASES and prompt.startswith('PR146_KPI_CLASSIFICATION_COLLISION'):
            from tests.test_pr146_staged_strategy_admission import _fresh_classification_collision_fixture
            malformed, repair, _ = _fresh_classification_collision_fixture()
            calls.append('classification-collision-retry')
            return repair if case.endswith('_resolved') else malformed
        if case in MISSING_SECTIONS:
            calls.append('provider-repair-empty')
            return ''
        if kwargs.get('task_type') == 'review':
            calls.append('offline-review')
            return json.dumps({'overall_score':87,'issues':[],
                               'recommendation':'board_ready','summary':'Simulated review result'})
        if case in FRESH_GAP_CASES and 'في وصف كل فجوة، افصل' in prompt:
            from release_engine_v3.pr146_gap_placeholders import gap_markers
            from release_engine_v3.pr146_provider_contract import section_meets_provider_contract
            candidate = sections['gaps']
            assert section_meets_provider_contract('gaps', candidate, 'ar')
            markers = gap_markers(candidate)
            if case == 'live_shape_gap_verification':
                assert not markers
                source = json.loads(prompt.split('GAP_SOURCE_INPUTS_JSON:\n',1)[1].split('\n',1)[0])
                assert 'التشفير' in source['reported_controls']
            else:
                slot, = markers
                assert slot['gap_id'] == ('2' if case in LIVE_SHAPE_GAP_CASES else '3')
                assert slot['field'] == 'description'
                if case in {'fresh_gap_intake_refused', 'live_shape_gap_unbound', 'live_shape_gap_recovered'} | COMBINED_LATE_CASES:
                    assert slot['kind'] == 'unbound_marker' and not slot['editable']
                    assert slot['refusal_reason'] == 'unbound_evidence_clause'
                else:
                    assert slot['kind'] == 'description_status_note' and slot['editable']
            calls.append('fresh-gap-table')
            return candidate
        if prompt.startswith('PR146_KPI_REPEATED_MEASURE_REPAIR'):
            assert case == REPEATED_KPI_CASE
            assert 'معرفات الصفوف المطلوبة: 11، 12' in prompt
            calls.append('scoped-kpi-row-retry')
            clean = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
            lines = clean.splitlines()
            i = next(i for i, line in enumerate(lines) if line.startswith('| # |'))
            return '\n'.join(lines[i:i+2] + [
                line for line in lines if line.startswith(('| 11 |', '| 12 |'))])
        if case in FRESH_KPI_CASES and 'خطة الجدول الجديد' in prompt:
            from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
            clean = _structural_sections()['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
            lines = clean.splitlines()
            by_row = {int(line.split('|')[1]): line for line in lines if re.match(r'^\| \d+ \|', line)}
            if case == REPEATED_KPI_CASE:
                awareness = next(n for n, line in by_row.items()
                                 if 'التصيد' in line and 'التوعية' in line)
                mttr = next(n for n, line in by_row.items() if 'MTTR' in line)
                conflicts = {11: awareness, 12: mttr}
            else:
                conflicts = {11: 2, 12: 9}
            for bad, original in conflicts.items():
                i = lines.index(by_row[bad])
                # Unique row IDs and titles; the underlying measures still collide.
                cells = by_row[original].split('|')
                cells[1] = f' {bad} '
                cells[2] = cells[2].rstrip() + ' للمتابعة الفصلية '
                lines[i] = '|'.join(cells)
            duplicate = '\n'.join(lines)
            codes = provider_section_contract_defects('kpis', duplicate, 'ar')
            expected_families = (('awareness_phishing', 'incident_response_mttr')
                                 if case == REPEATED_KPI_CASE else ('compliance', 'data_classification'))
            assert {'kpi_duplicate_family:' + family for family in expected_families} <= set(codes), codes
            corrected = 'KPI_MAIN_VALIDATION_CODES:' in prompt
            calls.append('corrected-kpi-table' if corrected else 'initial-kpi-table')
            if corrected:
                assert 'لم يُعتمد الجدول السابق' in prompt
            return clean if corrected and case.endswith('_corrected') else duplicate
        if 'REQUESTED_KPI_GUIDES_JSON:\n' in prompt:
            assert case in GUIDE_CASES | LIVE_SHAPE_POSITIVE_CASES | STAGED_FOUNDATION_CASES
            from release_engine_v3.pr146_kpi_guides import GUIDE_HEADING
            rows = json.loads(prompt.split('REQUESTED_KPI_GUIDES_JSON:\n')[1])
            source = (sections['kpis'].split('### مؤشرات المخاطر الرئيسية', 1)[0]
                      if case in COMBINED_LATE_CASES else _structural_sections()['kpis'])
            headings = list(GUIDE_HEADING.finditer(source))
            bodies = {head.group('num_ar'): source[head.end():headings[i + 1].start()
                      if i + 1 < len(headings) else len(source)].rstrip()
                      for i, head in enumerate(headings)}
            bodies['12'] = bodies['12'].replace('تحقق القياس 12-4',
                                                 'اعتماد سجل القياس الختامي')
            calls.append(('kpi-guide-batch', [row['row_num'] for row in rows]))
            return '\n\n'.join('#### دليل تقييم المؤشر رقم ' + row['row_num']
                               + bodies[row['row_num']] for row in rows)
        if prompt.startswith('PR146_OBJECTIVE_DCC_SLOT_RETRY'):
            assert case == DCC_SLOT_CASE and calls.count('objective-scope') == 1
            assert kwargs.get('structured_dcc_objective') is True
            calls.append('dcc-slot-retry')
            return json.dumps({
                'row_num': 10,
                'objective': 'حماية البيانات وتصنيف النسخ وإقامة البيانات السحابية وفق NCA CCC غيم-73',
                'target': '100% من النسخ الحساسة مصنفة وتقيم داخل المناطق المعتمدة',
                'rationale': 'منع النقل خارج النطاق المسموح وفق NCA DCC مع سجل أدلة إقامة البيانات',
                'timeframe': '6 أشهر',
            }, ensure_ascii=False)
        if prompt.startswith('PR146_BOUNDED_OBJECTIVE_SCOPE'):
            calls.append('objective-scope')
            assert kwargs.get('structured_objective_scope') is True
            if case in JOINT_VISION_CASES:
                from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
                from release_engine_v3.pr146_objective_scope import plan_objective_scope
                codes = provider_section_contract_defects('vision', joint_seed)
                assert set(codes) == {
                    'so_required_family_missing:awareness_training',
                    'so_required_family_missing:data_protection_dcc',
                    'so_target_without_scope', 'so_duplicate_family:framework_compliance',
                }
                plan = plan_objective_scope(joint_seed, codes, 8)
                assert plan and plan.scope_ids == ('3',)
                shape = json.loads(prompt.split('شكل الرد: ', 1)[1].splitlines()[0])
                assert shape['data_protection']['id'] == '10'
                return json.dumps({
                    'scopes': [{'id': '3', 'scope': 'متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات',
                                'proposed_measure': None}],
                    'awareness': {'id': '9', 'objective': 'رفع التوعية والتدريب ضد التصيد غيم-73',
                                  'target': '90% من الموظفين يبلغون محاكاة التصيد خلال يوم',
                                  'rationale': 'تحويل التدريب إلى سلوك قابل للقياس في قنوات البلاغات',
                                  'timeframe': '12 شهراً'},
                    'data_protection': {
                        'id': '10', 'objective': ('رفع امتثال NCA DCC' if case == DCC_SLOT_CASE
                                                  else 'حماية البيانات وتصنيف النسخ وإقامة البيانات السحابية وفق NCA CCC غيم-73'),
                        'target': '100% من النسخ الحساسة مصنفة وتقيم داخل المناطق المعتمدة',
                        'rationale': 'منع النقل خارج النطاق المسموح وفق NCA DCC مع سجل أدلة إقامة البيانات',
                        'timeframe': '6 أشهر',
                    },
                }, ensure_ascii=False)
            if case in COMBINED_LATE_CASES:
                shape = json.loads(prompt.split('شكل الرد: ', 1)[1].splitlines()[0])
                assert shape['scopes'] == [{'id': '2', 'scope': '…', 'proposed_measure': None},
                                            {'id': '3', 'scope': '…', 'proposed_measure': '…'}]
                assert shape['awareness'] is None
                data = {'scopes': [
                    {'id': '2', 'scope': 'من الضوابط المختارة ذات أدلة اختبار معتمدة',
                     'proposed_measure': '100% من الصلاحيات المعتمدة'},
                    {'id': '3', 'scope': 'سجل تنبيهات الحوادث الحرجة المعتمدة',
                     'proposed_measure': 'متوسط زمن كشف الحوادث الحرجة ≤ 12 دقيقة'}],
                    'awareness': None}
                if case == 'combined_late_pass':
                    if calls.count('objective-scope') == 1:
                        # Local replay of the live-equivalent shape error;
                        # the actual remote reply was not logged.
                        data['scopes'][1].pop('proposed_measure')
                    else:
                        assert 'objective_scope_row_invalid:measure_missing' in prompt
                elif case == 'combined_late_bad_objective':
                    data['scopes'][1]['proposed_measure'] = '0'
                    if calls.count('objective-scope') > 1:
                        assert 'objective_scope_row_invalid:measure_unverifiable' in prompt
                return json.dumps(data, ensure_ascii=False)
            return json.dumps({
                'scopes': [{'id': '2', 'scope': (
                    'من الضوابط المختارة ذات أدلة اختبار معتمدة'
                    if case == 'objective_scope' else '100% من الضوابط المختارة ذات أدلة اختبار معتمدة')}],
                'awareness': {
                    'id': '9', 'objective': 'رفع التوعية والتدريب ضد التصيد غيم-73',
                    'target': '90% من الموظفين يبلغون محاكاة التصيد خلال يوم',
                    'rationale': 'قياس سلوك الإبلاغ التجريبي في قنوات البلاغات',
                    'timeframe': '12 شهراً',
                },
            }, ensure_ascii=False)
        if prompt.startswith('أكمل الركيزة الثالثة فقط'):
            assert case in COMBINED
            calls.append('third-pillar')
            first_valid = 3 if case in CONVERGENCE_CASES else 2 if case == 'dcc_pillar_kpi_stale' else 1
            if calls.count('third-pillar') < first_valid:
                return ''
            source = _structural_sections()['pillars']
            body = source.split('### الهوية وحماية البيانات', 1)[1].split('### المرونة', 1)[0]
            reply = '## الركيزة 3: الهوية وحماية البيانات' + body.rstrip()
            if case.endswith('_rejected'):
                reply += '\n### الركيزة 4: المرونة واستمرارية الأعمال'
            return '```markdown\n' + reply + '\n```'
        if prompt.startswith('PR146_BOUNDED_COVERAGE_DELTA') and case in COMBINED:
            assert 'بنتيجة مستقلة لحماية البيانات وفق DCC' in prompt
            calls.append('dcc-delta')
            assert kwargs.get('structured_dcc_objective') is True
            return '```json\n' + json.dumps({
                'row_num': 9,
                'objective': 'رفع تغطية تصنيف البيانات الحساسة (ضوابط NCA DCC) غيم-73',
                'target': '95% من مجموعات البيانات الحساسة مصنفة في جرد الجهة',
                'rationale': 'إثبات اعتماد تصنيف المجموعات الحرجة',
                'timeframe': '6 أشهر',
            }, ensure_ascii=False) + '\n```'
        if prompt.startswith('PR146_BOUNDED_COVERAGE_DELTA'):
            if 'استخدم رقم الصف 9.' in prompt:
                calls.append('vision-delta')
                return ('| # | الهدف الاستراتيجي | المستهدف القابل للقياس | المبرر | الإطار الزمني |\n'
                        '|---|---|---|---|---|\n'
                        '| 9 | رفع التوعية والتدريب ضد التصيد غيم-73 | '
                        '90% من الموظفين يبلغون محاكاة التصيد خلال يوم | '
                        'قياس سلوك الإبلاغ التجريبي في قنوات البلاغات | 12 شهراً |')
            assert 'استخدم رقم الصف 13.' in prompt
            calls.append('kpi-delta')
            assert kwargs.get('structured_ccc_kpi') is True
            indicator = 'نسبة تطبيق MFA على الحسابات المميزة للمستأجر السحابي غيم-73'
            formula = '(عدد حسابات المستأجر السحابي المميزة ذات MFA مُختبر / إجمالي الحسابات المميزة في جرد المستأجر السحابي) × 100'
            row_id = 4 if case == 'coverage_delta_rejected' else 13
            assert 'CCC_KPI_JSON:\n' in prompt
            if case in COMBINED_LATE_CASES and case != 'combined_late_bad_ccc':
                from tests.test_pr146_ccc_delta_guide_identity import ccc_payload
                payload = ccc_payload()
                payload['row'].update(indicator=indicator, formula=formula)
                return json.dumps(payload, ensure_ascii=False)
            label = ': مؤشر مختلف عن الصف' if case == 'combined_late_bad_ccc' else ''
            return ('| # | وصف المؤشر | النوع | القيمة المستهدفة | صيغة الاحتساب | مصدر | التكرار | المالك |\n'
                    '|---|---|---|---|---|---|---|---|\n'
                    + f'| {row_id} | {indicator} | KPI | ≥ 95% | {formula} | جرد حسابات المستأجر وسجل اختبار MFA | شهري | مدير الهوية السحابية |\n\n'
                    + f'#### دليل تقييم المؤشر رقم {row_id}{label}\n\n'
                    '| الخطوة | الإجراء | الأداة / النظام | المسؤول | الناتج |\n'
                    '|---|---|---|---|---|\n'
                    '| 1 | مطابقة جرد الحسابات مع سجل الصلاحيات السحابي | جرد المستأجر | محلل الهوية | قائمة الحسابات المميزة |\n'
                    '| 2 | التحقق من نجاح اختبار MFA لكل حساب مميز | سجل المصادقة | محلل الهوية | نتائج موثقة |\n'
                    '| 3 | وسم القياس غير متاح إذا خلا الجرد من الحسابات | جدول القياس | مدير الهوية | حالة القياس |\n'
                    '| 4 | اعتماد النتيجة ومراجعة أسباب النقص | سجل القياس | مدير الهوية | نتيجة معتمدة |\n\n'
                    + '**الصيغة:** ' + formula)
        if 'GAP_PLACEHOLDERS_JSON:\n' in prompt:
            if case in {'live_shape_gap_recovered'} | COMBINED_LATE_CASES:
                calls.append('coverage-question')
                fields = json.loads(prompt.split('GAP_PLACEHOLDERS_JSON:\n', 1)[1])['fields']
                assert [f['row_number'] for f in fields] == ['2']
                return json.dumps({'repairs': [{'id': fields[0]['id'], 'verification_action':
                    PENDING_ENCRYPTION_RECOVERY}]}, ensure_ascii=False)
            calls.append('description-note')
            fields=json.loads(prompt.split('GAP_PLACEHOLDERS_JSON:\n',1)[1])['fields']
            assert [f['row_number'] for f in fields]==['3']
            return json.dumps({'repairs':[{'id':fields[0]['id'],'verification_action':
                'مراجعة سجل تسرب البيانات وتوثيق نتيجة التحقق'}]},ensure_ascii=False)
        if case in COMBINED_LATE_CASES and 'استكمل عائلة الضوابط لخطر واحد' in prompt:
            from tests.test_pr146_objective_risk_late_contract import risk_reply, RISK_ID
            assert RISK_ID in prompt
            calls.append('risk-row-7')
            return (risk_reply(evidence='نتائج فحص بوابة أخرى لا ترتبط بهذا الخطر')
                    if case == 'combined_late_bad_risk' else risk_reply())
        if kwargs.get('structured_environment'):
            calls.append('environment-json')
            assert 'ENVIRONMENT_CONTEXT_JSON:' in prompt
            payload = json.loads(_structured_environment_reply())
            payload['paragraphs'] = []
            if case == 'environment_json_rejected':
                payload['rows'][0].pop('evidence')
            return json.dumps(payload, ensure_ascii=False)
        if 'استكمل قسم البيئة التنظيمية والتهديدات' in prompt:
            calls.append('environment')
            if case.startswith('environment_json_'):
                return 'هذه فقرة توضيحية فقط لا تستكمل مصفوفة البيئة.'
            return matrix
        if kwargs.get('structured_maturity'):
            calls.append('maturity')
            return _bounded_maturity_reply(intent='progress')
        if case in STAGED_FOUNDATION_CASES or case == 'structured_pillars_refused':
            from release_engine_v3.pr146_provider_contract import (
                CCC_KPI_REQUIREMENT_AR, CCC_ROADMAP_REQUIREMENT_AR,
            )
            if prompt.startswith('اكتب جدول مؤشرات الأداء الرئيسية فقط.'):
                calls.append('staged-kpis')
                assert CCC_KPI_REQUIREMENT_AR in prompt
                # The main table and assessment guides are distinct stages.
                if case in CLASSIFICATION_COLLISION_CASES:
                    from tests.test_pr146_staged_strategy_admission import _fresh_classification_collision_fixture
                    return _fresh_classification_collision_fixture()[0]
                return sections['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
            heading = re.search(r'^## .+$', prompt, re.MULTILINE)
            if kwargs.get('structured_pillars'):
                from tests.test_pr146_structured_pillars import fixture_json
                assert 'JSON' in prompt and 'identity_data' in prompt
                vision_context = prompt.split('<source_vision>\n', 1)[1].split('\n</source_vision>', 1)[0]
                original_rows = re.findall(r'^\| \d+ \|.*$', sections['vision'], re.MULTILINE)
                assert len(original_rows) == (9 if case == 'expanded_objective_coverage' else 8)
                if case in JOINT_VISION_CASES:
                    from release_engine_v3.pr146_provider_contract import provider_section_contract_defects
                    expected_calls = ['initial', 'objective-scope']
                    if case == DCC_SLOT_CASE:
                        expected_calls.append('dcc-slot-retry')
                    assert calls == expected_calls, calls
                    assert all(row in vision_context for row in original_rows
                               if re.match(r'^\| [1457] \|', row))
                    assert provider_section_contract_defects('vision', vision_context) == []
                    assert '| 10 | حماية البيانات وتصنيف النسخ' in vision_context
                else:
                    assert all(row in vision_context for row in original_rows)
                calls.append('staged-pillars')
                raw = fixture_json(sections['pillars'])
                if case == 'structured_pillars_refused':
                    bad = json.loads(raw)
                    bad['pillars'][0]['initiatives'][0]['owner'] = 'غير محدد'
                    return json.dumps(bad, ensure_ascii=False)
                return raw
            for key in ('environment', 'gaps', 'roadmap', 'confidence'):
                canonical = app._CANONICAL_SECTION_HEADINGS['ar'][key]
                alternate = '## ' + app._AI_REPAIR_SECTION_HEADINGS[key]['ar']
                if ((heading and heading[0] in (canonical, alternate))
                        or f'أرجع فقط القسم: "{canonical}"' in prompt
                        or f'أرجع فقط القسم: "{alternate}"' in prompt):
                    if key == 'roadmap':
                        assert CCC_ROADMAP_REQUIREMENT_AR in prompt
                    if key == 'confidence':
                        from release_engine_v3.pr146_maturity import MATURITY_CONDITION_CONTRACT_AR
                        assert MATURITY_CONDITION_CONTRACT_AR in prompt
                    calls.append('maturity-intake-retry' if 'maturity_projection_source_target_unbound' in prompt
                                 else 'staged-' + key)
                    body = sections[key].split('\n', 1)[1]
                    if key == 'confidence' and case in STAGED_MATURITY:
                        from release_engine_v3.pr146_maturity import projection_facts
                        body = body.split('**مسار تطور النضج:', 1)[0].rstrip() + (
                            '\n\nمستوى النضج المستهدف: المستوى المُعرَّف (٣) خلال ١٨ شهراً '
                            'بشرط اجتياز اختبار استعادة الخدمة وتوثيق نتائجه في سجل المراجعة المعتمد.')
                        if (case == 'fourth_pillar_maturity_unbound'
                                or case == 'fourth_pillar_maturity_corrected'
                                and 'maturity_projection_source_target_unbound' not in prompt):
                            body = body.replace('المُعرَّف (٣)', 'المتقدم (٣)')
                            assert projection_facts(body).unknown_target
                        else:
                            assert projection_facts(body).complete
                    if case == 'classification_collision_resolved':
                        labels = {
                            'environment': '**٣) البيئة التنظيمية:**',
                            'gaps': '**٤) تحليل الفجوات:**',
                            'roadmap': '**٥) خارطة التنفيذ:**',
                            'confidence': '**٧) تقييم الجاهزية والمخاطر:**',
                        }
                        return labels[key] + '\n' + body
                    return canonical + '\n' + body
        if case in LIVE_SHAPE_POSITIVE_CASES:
            if prompt.startswith('اكتب جدول مؤشرات الأداء الرئيسية فقط.'):
                calls.append('kpis')
                main = sections['kpis'].split('### أدلة تقييم مؤشرات الأداء', 1)[0].rstrip()
                return app._CANONICAL_SECTION_HEADINGS['ar']['kpis'] + '\n' + main.split('\n',1)[1]
            first_heading = re.search(r'^## .+$', prompt, re.MULTILINE)
            for key in ('roadmap', 'confidence'):
                title = app._CANONICAL_SECTION_HEADINGS['ar'][key]
                if (first_heading and first_heading[0] == title
                        and prompt.startswith('أنت خبير استراتيجي')):
                    calls.append(key)
                    return title + '\n' + sections[key].split('\n',1)[1]
        for key in ('governance','traceability'):
            title='## '+app._AI_REPAIR_SECTION_HEADINGS[key]['ar']
            if ('Output only the requested section under heading '+title) in prompt:
                calls.append(key)
                return title+'\n'+sections[key].split('\n',1)[1].replace('لجنة حوكمة البيانات','لجنة حوكمة الأمن السيبراني')
        calls.append('unexpected:'+prompt[:360])
        raise AssertionError('unmapped offline prompt: '+prompt[:360])
    monkeypatch.setattr(app,'generate_ai_content',provider)
    actual_repair=app.ai_repair_strategy_section
    def report_repair(*args,**kwargs):
        try:
            return actual_repair(*args,**kwargs)
        except app.RepairError as exc:
            repair_rejections.append((kwargs.get('section_key'), str(exc)))
            print('OFFLINE_REPAIR_DIAGNOSTIC',kwargs.get('section_key'), str(exc), flush=True)
            raise
    monkeypatch.setattr(app,'ai_repair_strategy_section',report_repair)
    c=app.app.test_client()
    token='offline-replay-csrf'
    with c.session_transaction() as sess:
        sess.update(user_id=67,username='fixture-maas',role='user',lang='ar',csrf_token=token)
    payload=_contract_context(org_name='جهة قبول الأدلة السحابية 146',frameworks=list(SELECTED_FRAMEWORKS),
                              requested_frameworks=['nca_ecc','nca_dcc','nca_ccc'],
                              org_structure='hybrid',maturity_level='developing')
    if case in LIVE_SHAPE_GAP_CASES:
        payload.update(technologies=['التشفير','النسخ الاحتياطي والاستعادة'])
    if case == 'request_target_drift':
        payload['challenges'] = (
            'القرار المطلوب: ترتيب أولويات حماية الأنظمة الحكومية.\n'
            'المستهدف الاختباري المقترح: بحلول نهاية الربع القادم، التحقق بأدلة الإعدادات '
            'من أن التشفير مفعّل في 90% من الأنظمة الحرجة المسجلة في سجل الأصول INV-01.'
        )
    response=queued_post(app,c,monkeypatch,'/api/generate-strategy-async',payload,token)
    assert response.status_code==200,response.get_json()
    task=response.get_json()['task_id']
    state=c.get('/api/strategy-status/'+task).get_json()
    hist=c.get('/history?lang=ar')
    assert hist.status_code==200
    with sqlite3.connect(app.config.DB_PATH) as conn:
        records=conn.execute('select id, content_json from strategies where user_id=67').fetchall()
        if case in BASE_FOUNDATION_CASES:
            assert not conn.execute('select 1 from risk_register where source_type=?',
                                    ('ai_json_sync',)).fetchone()
    if not should_save:
        assert state['status']=='error', (state,calls)
        if case == 'request_target_drift':
            assert 'لم يحافظ على نطاق الطلب أو المستهدف المحدد' in state['error'], (state,calls)
            assert 'offline-review' not in calls
        elif case == 'environment_json_rejected':
            assert 'قسم البيئة' in state['error'],(state,calls)
            assert calls == ['initial', 'environment', 'environment-json']
        elif case in MISSING_SECTIONS:
            assert calls == ['initial', 'provider-repair-empty'], (state, calls)
            assert 'لم تُحفظ الاستراتيجية' in state['error'], (state, calls)
        elif case == 'structured_pillars_refused':
            assert 'الركائز' in state['error'], (state, calls)
            assert calls == ['initial', 'staged-pillars'], calls
        elif case == 'classification_collision_refused':
            assert 'جدول مؤشرات الأداء' in state['error'], (state, calls)
            assert calls[-2:] == ['staged-kpis', 'classification-collision-retry'], calls
            assert not any(isinstance(c, tuple) or c == 'staged-confidence' for c in calls)
        elif case == 'fourth_pillar_maturity_unbound':
            assert 'maturity_projection_source_target_unbound' in state['error'], (state, calls)
            assert calls[-2:] == ['staged-confidence', 'maturity-intake-retry'] and 'maturity' not in calls, calls
        elif case == 'fourth_pillar_refused':
            assert 'الركائز' in state['error'], (state, calls)
            assert calls == ['initial', 'fourth-pillar'], calls
        elif case == 'live_shape_gap_unbound':
            assert 'تحليل الفجوات' in state['error'], (state, calls)
            assert calls == ['initial', 'environment', 'fresh-gap-table'], calls
        elif case == 'fresh_gap_intake_refused':
            assert 'تحليل الفجوات' in state['error'], (state, calls)
            assert calls == ['initial', 'fresh-gap-table'], calls
        elif case == 'fresh_kpi_conflict_refused':
            assert 'جدول مؤشرات الأداء' in state['error'], (state, calls)
            assert calls.count('initial-kpi-table') == calls.count('corrected-kpi-table') == 1
            assert not any(isinstance(entry, tuple) for entry in calls)
        elif case in COMBINED_LATE_CASES:
            defect = {'combined_late_bad_objective': 'synth_failed:vision',
                      'combined_late_bad_risk': 'synth_failed:confidence',
                      'combined_late_bad_ccc': 'CCC:measurable_kpi'}[case]
            assert defect in state['error'], (state, calls)
            assert 'offline-review' not in calls
        elif case == 'objective_scope_rejected':
            assert 'synth_failed:vision' in state['error'], (state,calls)
            assert calls.count('objective-scope') == 2 and 'offline-review' not in calls, (state,calls)
        elif case in {'dcc_pillar_kpi_rejected', 'dcc_pillar_kpi_convergence_rejected'}:
            if case in CONVERGENCE_CASES:
                assert calls.count('third-pillar') == 3 and 'synth_failed:pillars' in state['error']
            assert any(section == 'pillars' and 'pillar_3_response_shape_invalid' in error
                       for section, error in repair_rejections), (state, repair_rejections)
            assert 'third-pillar' in calls and 'offline-review' not in calls
        elif case == 'coverage_delta_rejected':
            assert 'CCC:measurable_kpi' in state['error'], (state,calls)
            assert calls.count('kpi-delta') == 2 and 'offline-review' not in calls, (state,calls)
        else:
            assert 'تحليل الفجوات' in state['error'],(state,calls)
        assert 'اختيار الإطار' not in state['error']
        assert not records
        assert 'description-note' not in calls
        return
    assert state['status']=='done',(state,calls)
    if case in STAGED_FOUNDATION_CASES:
        if case == 'classification_collision_resolved':
            assert calls.count('classification-collision-retry') == 1, calls
            assert calls[0:2] == ['initial', 'staged-pillars'], calls
            assert calls.index('staged-kpis') < calls.index('classification-collision-retry') < calls.index('staged-confidence')
        if case in {'fourth_pillar_and_maturity', 'fourth_pillar_maturity_corrected'}:
            assert calls[1] == 'fourth-pillar' and 'maturity' not in calls, calls
            assert calls.count('maturity-intake-retry') == int(case == 'fourth_pillar_maturity_corrected'), calls
        assert [call for call in calls if isinstance(call, str) and call.startswith('staged-')
                and call not in {'staged-environment', 'staged-pillars'}] == [
            'staged-gaps', 'staged-roadmap', 'staged-kpis', 'staged-confidence']
        assert 'staged-environment' in calls or 'environment' in calls
    assert len(records)==1,(records,calls)
    sid=records[0][0]
    assert sid>0 and str(sid)!=task
    assert re.search(r'viewDocument\(\s*["\']strategy["\']\s*,\s*'+str(sid)+r'\b',hist.get_data(as_text=True),re.I)
    view=c.get(f'/api/document/strategy/{sid}').get_json()
    assert view['success'] and view['content']
    preview=view['content']
    if case in JOINT_VISION_CASES:
        assert calls.count('objective-scope') == 1
        assert calls.count('dcc-slot-retry') == int(case == DCC_SLOT_CASE)
        if case == DCC_SLOT_CASE:
            assert calls.index('objective-scope') < calls.index('dcc-slot-retry') < calls.index('staged-pillars')
        assert '≤ 12 دقيقة (متوسط زمن كشف الحوادث الحرجة في سجل التنبيهات)' in preview
        assert '90% من عقود الخدمات ضمن سجل المراجعة' in preview
    if case == 'expanded_objective_coverage':
        extra_row = next(line for line in preview.splitlines() if EXPANDED_OBJECTIVE in line)
        assert extra_row.startswith('| 9 |')
        assert 'من عقود الخدمات الحرجة المقيمة وفق سجلات غيم-73' in extra_row
    if case == 'fourth_pillar_maturity_corrected':
        assert 'المُعرَّف (٣)' in preview and 'المتقدم (٣)' not in preview
    if case == 'classification_collision_resolved':
        assert 'نسبة تقييم مخاطر الأطراف الثالثة غيم-73' in preview
        assert 'تصنيف النسخ وإقامة البيانات السحابية داخل المناطق المعتمدة' not in preview
    (tmp_path/'preview.md').write_text(preview)
    assert 'غيم-73' in preview and 'NCA CCC' in preview
    if case == 'fresh_kpi_conflict_corrected':
        assert calls.count('initial-kpi-table') == calls.count('corrected-kpi-table') == 1
        assert calls.index('corrected-kpi-table') < next(i for i, call in enumerate(calls)
                                                         if isinstance(call, tuple))
        assert 'للمتابعة الفصلية' not in preview
    if case == REPEATED_KPI_CASE:
        assert calls.count('initial-kpi-table') == calls.count('corrected-kpi-table') == 1
        assert calls.count('scoped-kpi-row-retry') == 1
        assert calls.index('corrected-kpi-table') < calls.index('scoped-kpi-row-retry')
        assert 'للمتابعة الفصلية' not in preview
    if case in GUIDE_CASES:
        assert [entry[1] for entry in calls if isinstance(entry, tuple)] == [
            [str(key) for key in range(start, start+4)] for start in (1, 5, 9)]
        assert 'اعتماد سجل القياس الختامي' in preview
    if case == 'dcc_pillar_kpi_stale' or case in CONVERGENCE_CASES:
        expected_failed_attempts = 2 if case in CONVERGENCE_CASES else 1
        assert calls.count('third-pillar') == expected_failed_attempts + 1, calls
        assert sum(section == 'pillars' and 'empty/insufficient' in error
                   for section, error in repair_rejections) == expected_failed_attempts, repair_rejections
    if case in COMBINED:
        assert 'third-pillar' in calls and 'dcc-delta' in calls, calls
        assert 'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73' in preview
        assert 'إثبات اعتماد تصنيف المجموعات الحرجة' in preview
    if case == 'objective_scope':
        assert calls.count('objective-scope') == 1, calls
        assert '95 (من الضوابط المختارة ذات أدلة اختبار معتمدة)' in preview
        assert 'توحيد سجل الأصول الرقمية غيم-73' in preview
        assert 'منع تضارب بيانات الجرد' in preview
    if case == 'coverage_delta':
        assert calls.count('vision-delta') == calls.count('kpi-delta') == 1, calls
        assert 'إثبات مراجعة تعاقدية مستقلة لعقود غيم-73' in preview
    if case == 'environment_json_retry':
        assert calls[:3] == ['initial', 'environment', 'environment-json'],calls
    if partial and case not in LIVE_SHAPE_GAP_CASES:
        assert 'environment' in calls and 'maturity' in calls,(state,calls)
    if case in {'bare','generic','wrapped','trailing_fact','fresh_gap_intake_repaired'}:
        if case == 'fresh_gap_intake_repaired':
            assert calls[:3] == ['initial', 'fresh-gap-table', 'description-note'], calls
        assert calls.count('description-note') == 1
        assert 'مراجعة سجل تسرب البيانات وتوثيق نتيجة التحقق' in preview
    else:
        assert 'description-note' not in calls
    if case in LIVE_SHAPE_POSITIVE_CASES:
        intake = [call for call in calls if call != 'environment-json']
        if case not in COMBINED_LATE_CASES:
            assert calls[:3] == ['initial', 'environment', 'fresh-gap-table'], calls
        else:
            assert intake[:3] == ['initial', 'environment', 'fresh-gap-table'], calls
            assert calls.count('environment-json') <= 1
        assert all(key in calls for key in ('roadmap', 'kpis', 'confidence'))
        expected_check = PENDING_ENCRYPTION_CHECK
        if case in {'live_shape_gap_recovered'} | COMBINED_LATE_CASES:
            assert intake[3] == 'coverage-question' and calls.count('coverage-question') == 1
            expected_check = PENDING_ENCRYPTION_RECOVERY
        assert PENDING_ENCRYPTION_GAP in preview and expected_check in preview
        assert 'بحاجة إلى تحقق' in preview
    if case == 'combined_late_pass':
        from tests.test_pr146_objective_risk_late_contract import EVIDENCE
        assert calls.count('objective-scope') == 2, calls
        assert all(calls.count(key) == 1 for key in ('risk-row-7', 'kpi-delta')), calls
        assert [entry[1] for entry in calls if isinstance(entry, tuple)] == [
            [str(key) for key in range(start, start + 4)] for start in (1, 5, 9)]
        assert f'دليل تقييم المؤشر رقم 13: نسبة تطبيق MFA على الحسابات المميزة للمستأجر السحابي غيم-73' in preview
        assert '95 (من الضوابط المختارة ذات أدلة اختبار معتمدة)' in preview and EVIDENCE in preview
        assert '100% من الصلاحيات المعتمدة' not in preview
    if case == 'trailing_fact':
        assert 'يتولى فريق الحماية مراجعة نتائج سجل التسرب.' in preview
    if case == 'wrapped':
        assert '(لم تتوفر معلومة موثقة في بيانات التقييم؛ خطوة التحقق المقترحة:' in preview
    if case=='documented':
        assert CASES[case] in preview
    e=c.get(f'/api/artifact-status-v2?artifact_type=strategy&artifact_id={sid}')
    assert e.status_code==200 and e.get_json()['next_action']=='review',e.get_json()
    def export_payload():
        return {'content':preview,'filename':f'strategy_{sid}','language':'ar',
                'artifact_type':'strategy','artifact_id':sid,'domain':view['domain'],
                'generation_mode':'consulting'}
    for fmt in ('docx','pdf'):
        blocked=c.post('/api/generate-'+fmt+'-async',json=export_payload(),headers={'X-CSRFToken':token})
        assert blocked.status_code==403,(fmt,blocked.status_code,blocked.get_json())
    review=c.post('/api/review-document-v2',json={'doc_type':'strategy','doc_id':sid,
                  'content':preview,'language':'ar','domain':view['domain']},
                  headers={'X-CSRFToken':token})
    assert review.status_code==200 and review.get_json()['artifact_status']=='publishable',review.get_json()
    assert calls.count('offline-review')==1
    print('REPLAY_CASE',case,sid,'draft→review→publishable',calls,flush=True)
    for fmt in ('docx','pdf'):
        ep='/api/generate-'+fmt+'-async'
        r=queued_post(app,c,monkeypatch,ep,export_payload(),token)
        assert r.status_code==200,(fmt,r.status_code,r.get_json())
        tid=r.get_json()['task_id']
        q=c.get('/api/export-status/'+tid).get_json()
        assert q['status']=='done',(fmt,q)
        f=c.get('/api/export-download/'+tid)
        assert f.status_code==200,(fmt,f.status_code,f.get_json())
        binary=f.get_data()
        assert binary.startswith(b'PK' if fmt=='docx' else b'%PDF'),fmt
        if fmt=='docx':
            from docx import Document
            doc=Document(io.BytesIO(binary)); assert doc.tables
        else:
            import fitz
            with fitz.open(stream=binary,filetype='pdf') as doc: assert doc.page_count>1
        from release_engine.rendered_evidence_validator import extract_docx_visible_text,extract_pdf_visible_text
        text=(extract_docx_visible_text if fmt=='docx' else extract_pdf_visible_text)(binary)
        assert 'NCA' in text and 'CCC' in text,(fmt, text[:300])
        samples = ['عدد حالات التسرب التجريبية المحجوبة / إجمالي حالات التسرب التجريبية']
        if case in JOINT_VISION_CASES:
            assert_coverage_delta_export_cells(
                preview, binary, fmt, include_kpi=False,
                objective_prefix='حماية البيانات وتصنيف النسخ وإقامة البيانات السحابية')
        if case == 'expanded_objective_coverage':
            assert_coverage_delta_export_cells(
                preview, binary, fmt, include_kpi=False, objective_prefix=EXPANDED_OBJECTIVE)
        if case in GUIDE_CASES:
            samples += ['اعتماد سجل القياس الختامي']
        if case in COMBINED:
            assert_coverage_delta_export_cells(
                preview, binary, fmt, include_kpi=False, dcc_objective=True)
            samples += ['الهوية وحماية البيانات']
        if case == 'objective_scope':
            # These two targets must survive in the named objectives in the
            # same physical table in Word and PDF. The supporting proposal
            # remains separate and may wrap visually.
            assert_coverage_delta_export_cells(preview, binary, fmt, include_kpi=False)
        if case in {'coverage_delta', 'combined_late_pass'}:
            assert_coverage_delta_export_cells(
                preview, binary, fmt, multirow_scope=case == 'combined_late_pass')
        if partial:
            samples += ['سجل الخدمة 3']
        if partial and case not in LIVE_SHAPE_GAP_CASES:
            samples += ['بشرط اجتياز اختبار استعادة الخدمة وتوثيق نتائجه']
        if case in LIVE_SHAPE_POSITIVE_CASES:
            assert_coverage_delta_export_cells(preview, binary, fmt, pending_gap=True)
        if case in {'bare','generic','wrapped','trailing_fact','fresh_gap_intake_repaired'}:
            samples += ['مراجعة سجل تسرب البيانات وتوثيق نتيجة التحقق']
        if case == 'trailing_fact':
            samples += ['يتولى فريق الحماية مراجعة نتائج سجل التسرب']
        if case == 'documented':
            samples += [CASES[case]]
        (tmp_path/f'strategy-{case}.{fmt}').write_bytes(binary)
        (tmp_path/f'strategy-{case}.{fmt}.txt').write_text(text)
        for sample in samples:
            assert folded(sample) in folded(preview) and folded(sample) in folded(text), (fmt, sample)
        print('REPLAY_EXPORT',case,fmt,len(binary),flush=True)
