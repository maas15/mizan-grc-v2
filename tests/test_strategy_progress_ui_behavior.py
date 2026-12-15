"""Behavioral regressions for actual shipped strategy progress and polling JS.

The Node harness executes the production Progress object, helper functions and
strategy form handler, controlling only DOM, time and HTTP boundaries. It never
imports app.py or contacts an AI provider.
"""
from pathlib import Path
import shutil
import subprocess
import pytest

HARNESS = Path(__file__).with_name('strategy_progress_ui_scenarios.js')
CASES = (
    'manual_progress', 'elapsed_eta', 'phase_telemetry', 'invalid_telemetry', 'done_success',
    'backend_error', 'done_unsuccessful', 'done_empty', 'preview_failure',
    'start_error', 'strategy_clarification_is_not_error_or_automatic_retry',
    'reopen_advisory_inputs_without_starting_work', 'start_session_expired', 'sync_fallback', 'html_async_unavailable', 'render_metadata_error',
    'stale_start_response', 'stale_poll_response', 'stale_network_failure',
    'stale_poll_timer', 'recovery_pending', 'recovery_terminal_error',
    'recovery_completed_task', 'recovery_active_task', 'stale_recovery_response', 'stale_manual_refresh', 'idle_probe_success',
    'hide_show_race', 'legacy_progress',
)

@pytest.mark.parametrize('scenario', CASES)
def test_strategy_progress_browser_behavior(scenario):
    node = shutil.which('node')
    assert node, 'Node.js is required to verify the shipped browser behavior'
    proc = subprocess.run([node, str(HARNESS), scenario], capture_output=True,
                          text=True, timeout=20)
    assert proc.returncode == 0, proc.stdout + proc.stderr
