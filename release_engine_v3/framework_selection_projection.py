"""Cyber documents follow the frameworks the user selected.

The Arabic / English cyber catalogue attributes its data-protection rows
(classification, encryption, DLP, sensitive-data handling) to NCA DCC and
writes "NCA ECC and NCA DCC" in objectives, KPIs and governance even when
the user selected NCA ECC alone. NCA ECC itself covers these topics
(subdomains 2-7 Data and Information Protection and 2-8 Cryptography), so
the rows stay and are attributed to NCA ECC; every mention of DCC is
removed. Nothing changes when DCC is selected, when no framework is
selected, or outside the cyber domain.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, Optional

_DCC_SELECTION = re.compile(r'\bDCC\b|data\s+cybersecurity\s+controls', re.I)
_ECC_SELECTION = re.compile(r'\bECC\b|essential\s+cybersecurity\s+controls', re.I)

# Order matters: the combined forms first, then the single mentions.
_RULES = (
    (re.compile(r'NCA\s*ECC\s*(?:و\s*|/\s*|,\s*|and\s+|&\s*)(?:NCA\s*)?DCC'), 'NCA ECC'),
    (re.compile(r'(?:NCA\s*)?DCC\s*(?:و\s*|/\s*|,\s*|and\s+|&\s*)NCA\s*ECC'), 'NCA ECC'),
    (re.compile(r'\bECC\s*/\s*DCC\b'), 'ECC'),
    (re.compile(r'\bECC\s*(?:و\s*|and\s+)DCC\b'), 'ECC'),
    (re.compile(r'NCA\s*DCC'), 'NCA ECC'),
    (re.compile(r'\bDCC\b'), 'ECC'),
    (re.compile(r'NCA\s*ECC(?:\s*(?:/|و|,|and|&)\s*NCA\s*ECC)+'), 'NCA ECC'),
)


def dcc_out_of_scope(domain: object, selected_frameworks: Optional[Iterable[Any]]) -> bool:
    """True for a cyber document whose explicit selection has ECC but no DCC."""
    if str(domain or '').strip().lower() not in (
            'cyber', 'cybersecurity', 'cyber security', 'الأمن السيبراني'):
        return False
    names = [str(f) for f in (selected_frameworks or []) if str(f).strip()]
    if not names:
        return False
    if any(_DCC_SELECTION.search(n) for n in names):
        return False
    return any(_ECC_SELECTION.search(n) for n in names)


def project_text(text: object) -> str:
    """Attribute DCC mentions to NCA ECC in one string."""
    out = str(text or '')
    if 'DCC' not in out:
        return out
    for pat, rep in _RULES:
        out = pat.sub(rep, out)
    return out


def project_sections(sections: Dict[str, Any]) -> Dict[str, Any]:
    return {k: (project_text(v) if isinstance(v, str) else v)
            for k, v in (sections or {}).items()}


def project_obj(obj: Any) -> Any:
    """Apply ``project_text`` to every string in a nested model."""
    if isinstance(obj, str):
        return project_text(obj)
    if isinstance(obj, list):
        return [project_obj(x) for x in obj]
    if isinstance(obj, tuple):
        return tuple(project_obj(x) for x in obj)
    if isinstance(obj, dict):
        return {k: project_obj(v) for k, v in obj.items()}
    return obj
