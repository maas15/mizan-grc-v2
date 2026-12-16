"""Structural contract for the fresh Arabic cyber pillar request."""
import json
import re

from release_engine_v3.document_quality_spec import (
    MAX_PILLAR_INITIATIVES, MIN_PILLAR_DESC_WORDS, MIN_PILLAR_INITIATIVES,
    REQUIRED_PILLAR_TITLES,
)
from release_engine_v3.rel32_table_schema_binding import schema_header_labels, schema_keys

_KEYS = schema_keys('pillar_initiatives')
_LABELS = schema_header_labels('pillar_initiatives', lang='ar')
_IDS = ('governance', 'protection', 'identity_data', 'resilience')


def structured_pillar_prompt():
    # Refuse inconsistent prompt/compiler contracts before the first paid call.
    from release_engine_v3.rel32_compiler import PROVIDER_SECTION_MIN_ROWS, PROVIDER_SECTION_SCHEMAS
    if (len(_IDS) != len(REQUIRED_PILLAR_TITLES) or len(set(_IDS)) != len(_IDS)
            or len(_LABELS) != len(_KEYS) or len(set(_KEYS)) != len(_KEYS)
            or PROVIDER_SECTION_SCHEMAS.get('pillars') != 'pillar_initiatives'
            or not 0 < MIN_PILLAR_INITIATIVES <= MAX_PILLAR_INITIATIVES
            or not 0 < PROVIDER_SECTION_MIN_ROWS.get('pillars', 0)
                   <= len(_IDS) * MIN_PILLAR_INITIATIVES):
        raise ValueError('pillar_schema_configuration_invalid')
    shape = {'pillars': [{'id': key, 'rationale': '', 'initiatives': [
        dict.fromkeys(_KEYS, '')]} for key in _IDS]}
    return '\n'.join((
        'أرجع كائن JSON واحداً فقط، دون Markdown أو تمهيد أو مفاتيح أخرى.',
        'ثبّت المعرّفات التالية بالترتيب: ' + '؛ '.join(
            f'{key}: {title}' for key, title in zip(_IDS, REQUIRED_PILLAR_TITLES)),
        'مخطط الحقول (مثال للبنية فقط؛ لا تترك قيمًا فارغة ولا تنسخ المثال):',
        json.dumps(shape, ensure_ascii=False),
        'لكل ركيزة فقرة من جملتين إلى ثلاث ترتبط بالجهة وبمتطلبات ECC أو DCC المطلوبة.'
        ' لا تُكرر الفقرة أو تستحدث ادعاء امتثال أو تنفيذ بلا دليل.',
        f'لكل ركيزة {MIN_PILLAR_INITIATIVES} إلى {MAX_PILLAR_INITIATIVES} مبادرات مختلفة، '
        f'والوصف لا يقل عن {MIN_PILLAR_DESC_WORDS} كلمة عربية. '
        'اذكر العمل، ودليل التنفيذ القابل للمراجعة، والمخرج، ومسؤولًا محددًا.',
        'اكتب كل قيمة كسطر نص عادي دون جداول أو وسوم HTML أو قيم نائبة.',
    ))


def _unique_object(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError('pillar_json_duplicate_key')
        out[k] = v
    return out


def render_structured_pillars(raw):
    """Compile only typed fields; no prose recovery, row invention or relaxed quality."""
    from release_engine_v3.pr146_provider_contract import (
        section_meets_provider_contract,
    )
    from release_engine_v3.pr146_confidence_evidence import strategy_cell_is_placeholder

    if not isinstance(raw, str) or len(raw) > 90_000:
        raise ValueError('pillar_json_invalid')
    text = raw.lstrip('\ufeff').strip()
    envelope = re.fullmatch(r'```(?:json)?[ \t]*\r?\n([\s\S]+)\r?\n```', text, re.I)
    try:
        obj = json.loads(envelope[1] if envelope else text, object_pairs_hook=_unique_object)
    except (json.JSONDecodeError, RecursionError):
        raise ValueError('pillar_json_invalid') from None
    if not isinstance(obj, dict) or set(obj) != {'pillars'} or not isinstance(obj['pillars'], list):
        raise ValueError('pillar_json_root')
    if len(obj['pillars']) != len(_IDS):
        raise ValueError('pillar_json_count')

    def plain(value):
        if (type(value) is not str or not value or value != value.strip()
                or strategy_cell_is_placeholder(value)
                or value in {"غير محدد", "غير محددة", "غير متاح", "غير متاحة"}
                or any(ord(ch) < 32 or ch in '|<>`\u0085\u2028\u2029' for ch in value)
                or re.match(r'^(?:#{1,6}\s|\[SECTION\]|[-*]\s)', value)):
            raise ValueError('pillar_json_cell')
        return value

    output = ['## 2. الركائز الاستراتيجية', '']
    for key, title, item in zip(_IDS, REQUIRED_PILLAR_TITLES, obj['pillars']):
        if not isinstance(item, dict) or set(item) != {'id', 'rationale', 'initiatives'}:
            raise ValueError('pillar_json_fields')
        if item['id'] != key:
            raise ValueError('pillar_json_identity')
        rows = item['initiatives']
        if not isinstance(rows, list) or not MIN_PILLAR_INITIATIVES <= len(rows) <= MAX_PILLAR_INITIATIVES:
            raise ValueError('pillar_json_initiative_count')
        paragraph = plain(item['rationale'])
        if len(paragraph.split()) < 10:
            raise ValueError('pillar_json_rationale')
        output.extend(['### ' + title, '', paragraph, '', '| ' + ' | '.join(_LABELS) + ' |',
                       '|' + '|'.join('---' for _ in _LABELS) + '|'])
        for row in rows:
            if not isinstance(row, dict) or set(row) != set(_KEYS):
                raise ValueError('pillar_json_row_fields')
            output.append('| ' + ' | '.join(plain(row[k]) for k in _KEYS) + ' |')
        output.append('')
    artifact = '\n'.join(output)
    if not section_meets_provider_contract('pillars', artifact, 'ar'):
        raise ValueError('pillar_json_content_contract')
    return artifact


def pillar_native_schema():
    """Use only the transport's supported JSON Schema subset."""
    text = {'type': 'string'}
    row = {'type': 'object', 'additionalProperties': False,
           'properties': dict.fromkeys(_KEYS, text), 'required': list(_KEYS)}
    pillar = {
        'type': 'object', 'additionalProperties': False,
        'properties': {
            'id': {'type': 'string', 'enum': list(_IDS)},
            'rationale': text,
            'initiatives': {'type': 'array', 'minItems': 1, 'items': row},
        },
        'required': ['id', 'rationale', 'initiatives'],
    }
    return {'type': 'object', 'additionalProperties': False,
            'properties': {'pillars': {'type': 'array', 'items': pillar, 'minItems': 1}},
            'required': ['pillars']}


def decode_pillar_native_reply(response):
    """An abnormal terminal status cannot admit even JSON-looking text."""
    if getattr(response, 'stop_reason', None) != 'end_turn':
        return '{"transport_error":"pillar_native_incomplete"}'
    blocks = getattr(response, 'content', ())
    values = [getattr(b, 'text', None) for b in blocks if getattr(b, 'type', None) == 'text']
    if len(values) != 1 or type(values[0]) is not str:
        return '{"transport_error":"pillar_native_wrong_response"}'
    return values[0]
