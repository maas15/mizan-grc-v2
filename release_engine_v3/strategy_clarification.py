"""Pre-generation clarification for an explicitly requested advisory strategy.

A stored input draft is not a strategy, does not unlock export, and must never
be sent to generation until the user submits the completed request.
"""
from __future__ import annotations

import re
import unicodedata


STRATEGY_CLARIFICATION_FORM = 'strategy_clarification'
# Only ask about a target explicitly supplied by the user, never about a
# percentage introduced by the model, a reported baseline, or other evidence.
_PERCENT_LITERAL = r'(?:[≤≥<>]=?\s*)?\d{1,3}(?:[.٫,]\d{1,2})?\s*[%٪]'
_BARE_PERCENT = re.compile(r'^(' + _PERCENT_LITERAL + r')\s*[.!؟]?$')
_EXPLICIT_TARGET = re.compile(
    r'^(?:الهدف|المستهدف|القيمة المستهدفة|النسبة المستهدفة|المستهدف المطلوب|'
    r'target|target value|desired target)\s*(?:[:：=]\s*|\s+)('
    + _PERCENT_LITERAL + r')\s*[.!؟]?$', re.I)

_CASE_FIELDS = ('challenges', 'purpose', 'requirements')
_GENERIC = frozenset({
    'none', 'not specified', 'n a', 'unknown', 'not available', 'no challenge',
    'no challenges', 'no specific goal', 'i don t know', 'لا اعلم', 'لا يوجد',
    'لا توجد تحديات', 'لا شيء', 'غير محدد', 'غير معروف', 'غير متاح',
})
_TEXT_FIELDS = {
    'org_name': 250, 'sector': 250, 'size': 250, 'budget': 250,
    'org_structure': 250, 'additional_tech': 3000, 'maturity_level': 250,
    'challenges': 8000, 'purpose': 3000, 'requirements': 5000, 'scope': 3000,
    'doc_subtype': 40, 'generation_mode': 40,
}


def advisory_strategy_request(data):
    # Preserve legacy/default API calls and dedicated non-strategy documents.
    kind = str(data.get('document_type') or data.get('doc_type') or 'strategy').strip().lower()
    return (kind in ('strategy', 'strategy document')
            and data.get('generation_mode') in ('consulting', 'assurance'))


def is_substantive_case_text(value):
    if not isinstance(value, str):
        return False
    normalized = unicodedata.normalize('NFKC', value).casefold()
    normalized = ''.join(c for c in normalized if unicodedata.category(c) != 'Mn')
    normalized = normalized.translate(str.maketrans('أإآىـ', 'اااي '))
    words = re.findall(r'[^\W\d_]+', normalized)
    return len(words) >= 2 and ' '.join(words) not in _GENERIC


def submitted_case_priority(data):
    for field in _CASE_FIELDS:
        value = data.get(field)
        if is_substantive_case_text(value):
            return value.strip()
        if field == 'requirements' and isinstance(value, (tuple, list)):
            clean = [item.strip() for item in value[:16] if is_substantive_case_text(item)]
            if clean:
                return '\n'.join(clean)
    return ''


def input_draft(data):
    """Keep form inputs only, never internal state, claims, or uploaded bytes."""
    cleaned = {key: data[key].strip()[:limit] for key, limit in _TEXT_FIELDS.items()
               if isinstance(data.get(key), str)}
    for key in ('frameworks', 'technologies'):
        value = data.get(key) or ()
        if isinstance(value, str):
            value = (value,)
        cleaned[key] = list(dict.fromkeys(item.strip()[:300] for item in value[:64]
                                 if isinstance(item, str) and item.strip())) if isinstance(value, (list, tuple)) else []
    return cleaned



def unscoped_submitted_target(data):
    """Detect an explicitly bare target; do not guess intent from any number."""
    for key in _CASE_FIELDS:
        raw = data.get(key)
        values = raw[:16] if key == 'requirements' and isinstance(raw, (tuple, list)) else (raw,)
        for value in values:
            if not isinstance(value, str):
                continue
            clean = unicodedata.normalize('NFKC', value).strip()
            clean = ''.join(c for c in clean if unicodedata.category(c) != 'Cf')
            bare = _BARE_PERCENT.fullmatch(clean)
            if bare:
                return bare.group(1).strip()
            for line in re.split(r'[\n؛;]', clean):
                match = _EXPLICIT_TARGET.fullmatch(line.strip())
                if match:
                    return match.group(1).strip()
    return ''


def target_clarification_message(lang, target):
    if lang == 'ar':
        return f'ما الذي تريد أن يقيسه المستهدف «{target}»، وعلى أي مجموعة يُطبّق؟'
    return f'What should the target “{target}” measure, and which group does it apply to?'


def clarification_message(lang):
    if lang == 'ar':
        return ('ما القرار أو النتيجة التي تريد أن تساعدك الاستراتيجية على تحقيقها أولًا؟ '
                'اذكر الخدمة أو العملية المعنية في جملة واحدة.')
    return ('What decision or outcome should this strategy help you achieve first? '
            'Name the affected service or process in one sentence.')
