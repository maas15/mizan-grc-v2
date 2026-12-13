"""Append provider-supplied control evidence to one identified source risk."""

from dataclasses import dataclass
import json
import re

from release_engine.risk_treatment_model import _parse_risk_rows
from release_engine_v3.document_quality_spec import (
    _CONTROL_FAMILY_KEYWORDS, _risk_treatment_substantive, check_risk_register_schema,
)
from release_engine_v3.pr146_confidence_evidence import (
    bound_confidence_risk_rows, strategy_cell_is_placeholder,
)
from release_engine_v3.rel32_compiler import _provider_column_indices, _provider_table_cells
from release_engine_v3.rel32_table_schema_binding import REL32_TABLE_SCHEMAS


class RiskControlError(ValueError):
    """Safe diagnostic with no source values."""


@dataclass(frozen=True)
class RiskControlTarget:
    facts: tuple[str, ...]
    insertion: int


def missing_control_target(source, defects):
    """Bind a lone DQS diagnostic to the owned source row and its treatment end."""
    if len(defects) != 2 or 'risk_missing_control_family' not in defects:
        return None
    positions = [re.fullmatch(r'risk_missing_control_family_row:(\d+)', code) for code in defects]
    positions = [int(match[1]) for match in positions if match]
    if len(positions) != 1:
        return None
    _, treatments = check_risk_register_schema(source)
    rows = bound_confidence_risk_rows(source) or []
    if len(rows) != len(treatments) or not 1 <= positions[0] <= len(treatments):
        raise RiskControlError('risk_control_source_ambiguous')
    item = treatments[positions[0] - 1]
    matches = [row for row in rows if (row[1], row[4], row[5]) == (
        item['risk'], item['treatment'], item['owner'])]
    if len(matches) != 1 or item['linked_control_family']:
        raise RiskControlError('risk_control_source_ambiguous')
    target = matches[0]

    def number(row):
        digits = re.search(r'\d+', row[0])[0]
        return ''.join(str(int(digit)) for digit in digits).lstrip('0')

    if sum(number(row) == number(target) for row in rows) != 1:
        raise RiskControlError('risk_control_id_ambiguous')

    lines = source.splitlines(keepends=True)
    _, header, _ = _parse_risk_rows(source)
    if header < 0:
        raise RiskControlError('risk_control_table_missing')
    indices = _provider_column_indices(
        _provider_table_cells(lines[header]), REL32_TABLE_SCHEMAS['risk_register']['columns'])
    if not indices:
        raise RiskControlError('risk_control_header_unbound')
    offset = sum(map(len, lines[:header + 2]))
    for line in lines[header + 2:]:
        if not line.lstrip().startswith('|'):
            break
        cells = _provider_table_cells(line)
        if len(cells) > max(indices) and tuple(cells[i] for i in indices) == target:
            pipes = list(re.finditer(r'(?<!\\)\|', line))
            column = indices[4]
            start = pipes[column].end()
            end = pipes[column + 1].start() if column + 1 < len(pipes) else len(line)
            return RiskControlTarget(target, offset + start + len(line[start:end].rstrip()))
        offset += len(line)
    raise RiskControlError('risk_control_row_unbound')


_HEADER = ('رقم الخطر', 'اسم الخطر', 'عائلة الضوابط', 'تطبيق الضابط', 'دليل التحقق')


def control_prompt(target, context):
    return (
        'استكمل عائلة الضوابط لخطر واحد في تقييم الثقة والمخاطر. '
        'أرجع صف Markdown واحداً بالأعمدة التالية. انسخ رقم الخطر واسمه حرفياً. '
        'سمّ عائلة الضوابط ذات الصلة صراحة. صف إجراءً محدداً لهذه المعالجة في ثماني '
        'كلمات على الأقل واستخدم فيه عبارة من كلمتين متتاليتين على الأقل من اسم الخطر '
        'أو خطته. سمّ في عمود الدليل مستنداً أو مخرجاً يمكن فحصه وبيّن ما يثبته '
        'بأربع كلمات مختلفة على الأقل. اربط الدليل بعبارة من كلمتين متتاليتين من الخطر '
        'أو الخطة أو الإجراء، واستخدم في كل عبارة ربط كلمة واحدة على الأقل من أربعة أحرف أو أكثر. '
        'لا تنسخ الدليل من الإجراء، ولا تكرر الإجراء أو الدليل من نص الخطة. '
        'لا تدّع وجود دليل فعلي ولا تُعد كتابة بقية القسم.\n| '
        + ' | '.join(_HEADER) + ' |\n'
        + json.dumps(context, ensure_ascii=False, default=str) + '\n'
        + json.dumps(dict(zip(('risk_id', 'risk', 'likelihood', 'impact', 'treatment', 'owner'),
                              target.facts)), ensure_ascii=False)
    )


def _shares_source_phrase(value, *sources):
    def pairs(value):
        words = re.findall(r'\w+', value.casefold())
        return {(a, b) for a, b in zip(words, words[1:]) if max(len(a), len(b)) >= 4}

    terms = pairs(value)
    return any(terms & pairs(source) for source in sources)


def append_control_evidence(source, target, reply):
    """Only one insertion is possible. The provider cannot replace any source text."""
    lines = [line.strip() for line in reply.splitlines() if line.strip()]
    if (len(lines) == 3 and tuple(_provider_table_cells(lines[0])) == _HEADER
            and re.fullmatch(r'\|(?:\s*:?-{3,}:?\s*\|){5}', lines[1])):
        lines = lines[2:]
    if len(lines) != 1 or not lines[0].startswith('|'):
        raise RiskControlError('risk_control_response_shape')
    cells = _provider_table_cells(lines[0])
    if len(cells) != len(_HEADER) or tuple(cells[:2]) != target.facts[:2]:
        raise RiskControlError('risk_control_identity_mismatch')
    family, action, evidence = cells[2:]
    placeholders = re.compile(
        r'\b(?:tbd|todo|tba|placeholder)\b|ي[ُ]?حدد لاحق|سيتم تحديده لاحق|لم يحدد|غير محدد',
        re.I)
    if any(strategy_cell_is_placeholder(cell) or placeholders.search(cell)
           or any(ch in cell for ch in '|<>[]`') for cell in (family, action, evidence)):
        raise RiskControlError('risk_control_evidence_invalid')
    framework_names = {'ecc', 'dcc', 'sdaia', 'ndmo', 'pdpl'}
    families = {name for name, words in _CONTROL_FAMILY_KEYWORDS.items()
                if any(word in family.casefold() for word in words if word not in framework_names)}
    if not families:
        raise RiskControlError('risk_control_evidence_incomplete:family_unrecognized')
    if not _risk_treatment_substantive(action):
        raise RiskControlError('risk_control_evidence_incomplete:action_not_substantive')
    if not _shares_source_phrase(action, target.facts[1], target.facts[4]):
        raise RiskControlError('risk_control_evidence_incomplete:action_not_source_bound')
    if not _shares_source_phrase(evidence, target.facts[1], target.facts[4], action):
        raise RiskControlError('risk_control_evidence_incomplete:evidence_not_source_bound')
    if len(set(re.findall(r'\w+', evidence))) < 4:
        raise RiskControlError('risk_control_evidence_incomplete:evidence_not_substantive')
    if evidence in action or action in target.facts[4] or evidence in target.facts[4]:
        raise RiskControlError('risk_control_evidence_incomplete:duplicated_material')
    suffix = f' — {family}: {action}. دليل التحقق: {evidence}'
    result = source[:target.insertion] + suffix + source[target.insertion:]
    _, treatments = check_risk_register_schema(result)
    if not any(item['risk'] == target.facts[1] and item['owner'] == target.facts[5]
               and item['treatment'] == target.facts[4] + suffix
               and item['linked_control_family'] in families for item in treatments):
        raise RiskControlError('risk_control_family_binding_mismatch')
    return result
