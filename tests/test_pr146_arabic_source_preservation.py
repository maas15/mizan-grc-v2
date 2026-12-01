"""Offline regressions for source words passing through the actual Arabic gates."""

from __future__ import annotations

import pytest

from release_engine.arabic_language_gate import (
    _find_residues,
    apply_arabic_final_gate,
    repair_arabic_canonical_text_before_freeze,
)


def _source(description):
    return (
        '## تحليل الفجوات\r\n\r\n'
        '| # | الفجوة | الوصف | الأولوية | الحالة |\r\n'
        '|---|---|---|---|---|\r\n'
        f'| 6 | ملكية الخدمة | {description} | عالية | مفتوحة |  \r\n'
    )


def _assert_gate_results(source, expected):
    for gate, passed_key in (
        (apply_arabic_final_gate, 'arabic_quality_passed'),
        (repair_arabic_canonical_text_before_freeze, 'arabic_canonical_repair_passed'),
    ):
        repaired, diagnostic = gate({'gaps': source}, lang='ar')
        assert repaired == {'gaps': expected}
        assert diagnostic[passed_key]
        assert diagnostic['residues_after'] == []
        repeated, repeated_diagnostic = gate(repaired, lang='ar')
        assert repeated == repaired
        assert repeated_diagnostic[passed_key]
        assert repeated_diagnostic['residues_after'] == []


@pytest.mark.parametrize('word', [
    'المستفيدة', 'المستفيد', 'المستفيدون', 'المستفيدين', 'المستفيدات',
    'مستفيدة', 'والمستفيدة', 'للمستفيدين',
])
def test_beneficiary_words_keep_exact_source_bytes_through_arabic_gates(word):
    source = _source('الجهة ' + word)
    assert _find_residues(source) == []
    _assert_gate_results(source, source)


def test_existing_protected_words_are_not_reported_as_residues():
    source = _source('الشفافية والاتفاقية والإضافية والكافية')
    assert _find_residues(source) == []
    _assert_gate_results(source, source)


@pytest.mark.parametrize('bad,good', [
    ('الخدمةفيها', 'الخدمة فيها'),
    ('المستفيدةفيها', 'المستفيدة فيها'),
    ('المستفيدةمعها', 'المستفيدة معها'),
    ('الشفافيةفيها', 'الشفافية فيها'),
    ('للتعاملمع المخاطر', 'للتعامل مع المخاطر'),
])
def test_real_glue_including_after_protected_words_is_repaired_and_idempotent(bad, good):
    source = _source(bad)
    expected = _source(good)
    assert _find_residues(source)
    _assert_gate_results(source, expected)
    assert _find_residues(expected) == []
