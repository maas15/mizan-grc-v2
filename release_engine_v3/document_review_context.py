"""Bounded whole-document representation for case-aware quality review."""
import re

from release_engine_v3.authored_document_contract import DOC_TYPE_PLANNING, document_case_plan

_REVIEW_BUDGET = 3000
_FULL_REVIEW_LIMIT = 48000
_HEADING = re.compile(r'^#{1,6}[ \t]+[^\n]+$', re.M)


def _document_excerpt(text, budget=_REVIEW_BUDGET):
    text = text.strip()
    if len(text) <= budget:
        return text, True
    # Keep headings and body in document order without treating instructions
    # embedded in the document as directive text.
    offsets = [match.start() for match in _HEADING.finditer(text)]
    starts = sorted({0, *offsets})
    blocks = [text[a:b].strip() for a,b in zip(starts, [*starts[1:], len(text)])]
    blocks = [block for block in blocks if block]
    # Even for a large section list, include the tail rather than quietly
    # using only the prefix. Sampling is declared to the reviewer.
    max_blocks = max(2, budget // 115)
    if len(blocks) > max_blocks:
        indices = [(len(blocks) - 1) * i // (max_blocks - 1) for i in range(max_blocks)]
        blocks = [blocks[i] for i in indices]
    markers = '\n\n'
    allowance = max(48, (budget - len(markers)*(len(blocks)-1)) // len(blocks))
    snippets = []
    for block in blocks:
        if len(block) <= allowance:
            snippets.append(block)
            continue
        # Preserve the beginning (heading and often table header) and a
        # sample at the end (last row or closing action) of every long block.
        flag = '\n[…]\n'
        head = (allowance - len(flag)) * 2 // 3
        snippets.append(block[:head].rstrip() + flag + block[-(allowance-head-len(flag)):].lstrip())
    result = markers.join(snippets)
    assert len(result) <= budget
    return result, False


def build_document_review_context(content, kind, language, case):
    """Reviewer-facing criteria + bounded sample; never assert unexamined coverage."""
    complete = len(content.strip()) <= _FULL_REVIEW_LIMIT
    excerpt = content.strip() if complete else _document_excerpt(content)[0]
    lang_index = 0 if language == 'ar' else 1
    rules = DOC_TYPE_PLANNING.get(kind)
    typed = rules[lang_index] if rules else (
        'حدّد معايير تناسب نوع الوثيقة ونطاقها المدون.' if lang_index == 0 else
        'Use criteria suited to the documented type and scope.')
    criteria = document_case_plan(kind, case)['checks'] if rules else []
    case_brief = {}
    for key in ('purpose', 'scope', 'audience', 'decision', 'operating_context'):
        value = case.get(key)
        if isinstance(value, str) and value.strip():
            case_brief[key] = value.strip()[:600]
    return {
        'criteria': typed, 'case_checks': criteria, 'case_brief': case_brief,
        'coverage': 'complete_text' if complete else 'section_samples',
        'document_text': excerpt,
    }
