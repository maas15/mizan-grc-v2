"""A pending check is not a finding, and a proposed action is not evidence."""
import json

import pytest

from release_engine_v3.pr146_gap_placeholders import (
    apply_gap_actions, bind_reported_coverage_questions, gap_markers,
)

HEAD = ('## تحليل الفجوات\n\n| # | الفجوة | الوصف | الأولوية | الحالة |\n'
        '|---|---|---|---|---|\n')
LABEL = 'التحقق من نطاق تغطية التشفير وإدارة المفاتيح'
DESC = 'نطاق تغطية التشفير غير محدد'
STATUS = 'بحاجة إلى تحقق'
ACTION = 'مطابقة نطاق التشفير مع سجل الأنظمة'


def row(label=LABEL, description=DESC, status=STATUS, id=2):
    return f'| {id} | {label} | {description} | عالية | {status} |\n'


def reply(action=ACTION, ident=1):
    return json.dumps({'repairs': [{'id': ident, 'verification_action': action}]}, ensure_ascii=False)


def bind(text, controls):
    return bind_reported_coverage_questions(text, gap_markers(text), controls)


def test_one_intake_description_span_changes_nothing_else():
    line = row(description=DESC + '.')
    unchanged = row('مراجعة سلامة النسخ الاحتياطي', 'اختبار سلامة النسخ', 'مفتوحة', 3)
    text = HEAD + unchanged + line
    slot, = bind(text, ['التشفير', 'النسخ الاحتياطي والاستعادة'])
    assert gap_markers(text)[0]['editable'] is False
    assert slot['editable'] and slot['kind'] == 'reported_coverage_question'
    fixed = apply_gap_actions(text, [slot], reply())
    assert fixed == HEAD + unchanged + line.replace(DESC, 'إجراء تحقق مقترح: ' + ACTION)
    assert not gap_markers(fixed)


@pytest.mark.parametrize(('body', 'controls'), [
    (row(), []),
    (row(), ['تشفير النسخ الاحتياطية']),
    (row(), 'التشفير'),
    (row(label='ضعف تغطية التشفير'), ['التشفير']),
    (row(status='مفتوحة'), ['التشفير']),
    (row(description=DESC + '؛ يتولى فريق مراجعة السجل.'), ['التشفير']),
    (row(description='المالك: غير محدد'), ['التشفير']),
    (row(label='التحقق من النسخ الاحتياطي'), ['التشفير']),
    (row() + row(label='التحقق من نطاق تغطية النسخ'), ['التشفير']),
    (row() + row(id=3), ['التشفير']),
])
def test_unanchored_ambiguous_and_required_values_remain_blocked(body, controls):
    text = HEAD + body
    slots = bind(text, controls)
    assert slots and not any(slot['editable'] for slot in slots)


@pytest.mark.parametrize(('action', 'id'), [
    ('مراجعة نطاق الأنظمة مع السجل', 1),
    ('مراجعة التشفير مع سجل الأنظمة 99', 1),
    ('مراجعة تقرير التشفير باسم أحمد', 1),
    ('مطابقة نطاق التشفير مع سجل الأنظمة', 2),
])
def test_invented_values_moved_slots_and_unlinked_actions_are_rejected(action, id):
    text = HEAD + row()
    slots = bind(text, ['التشفير'])
    assert slots[0]['editable']
    with pytest.raises(ValueError, match='gap_placeholder_'):
        apply_gap_actions(text, slots, reply(action, id))
