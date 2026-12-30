"""The review of a finished document is read even when its JSON is not perfect."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from release_engine_v3 import quality_review as q  # noqa: E402

ANSWER = ('{"overall_score":78,"dimension_scores":{"completeness":80},"issues":['
          '{"severity":"high","section":"4","issue":"الحالة "مفتوحة" غير مؤرخة",'
          '"suggestion":"اذكر "الموعد" لكل فجوة"},'
          '{"severity":"low","section":"5","issue":"س","suggestion":"ص"}],'
          '"recommendation":"management_review","summary":"جيدة "إجمالاً"."}')


def test_quotes_inside_a_sentence():
    got = q.parse(ANSWER)
    assert got['overall_score'] == 78 and len(got['issues']) == 2
    assert got['issues'][0]['issue'] == 'الحالة "مفتوحة" غير مؤرخة'
    assert got['recommendation'] == 'management_review'


def test_an_answer_cut_at_its_size_limit_keeps_its_whole_issues():
    got = q.parse(ANSWER[:ANSWER.index('"س"')])
    assert got['overall_score'] == 78 and len(got['issues']) == 1
    assert got['recommendation'] == 'management_review'


def test_no_verdict_is_made_up():
    for raw in ('', 'تعذر', '{"a":1}', '{"overall_score":', '[]', '{}'):
        assert q.parse(raw) is None, raw
