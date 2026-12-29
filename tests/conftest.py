"""Settings every test file needs, so that each one also runs on its own.

``app`` refuses to start without an admin password, and the default database
file kept rows from one run to the next."""
import os
import tempfile

os.environ.setdefault('TESTING', '1')
os.environ.setdefault('ADMIN_PASSWORD', 'test-admin-password')
os.environ.setdefault('SECRET_KEY', 'test-secret-key')
os.environ.setdefault(
    'DATABASE_PATH',
    os.path.join(tempfile.mkdtemp(prefix='mizan-tests-'), 'test.db'))

# The saved-strategy documents were read from one developer's machine; the same
# files (the tests check their hashes) are kept in the repository.
_FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures', 'mizan_contract_r')
for _name, _file in (
        ('MIZAN_DOCX_POSITIVE_FIXTURE', 'MIZAN_CONTRACT_R_POSITIVE_STRATEGY_02.md'),
        ('MIZAN_DOCX_POSITIVE_EXPECTED',
         'MIZAN_CONTRACT_R_POSITIVE_EXPECTED_CONTENT_02.json'),
        ('MIZAN_DOCX_REFUSAL_FIXTURE', 'REAL_DOCX_STRATEGY_FIXTURE.md'),
        ('MIZAN_DOCX_REFUSAL_EXPECTED', 'REAL_DOCX_EXPECTED_CONTENT.json')):
    os.environ.setdefault(_name, os.path.join(_FIXTURES, _file))
