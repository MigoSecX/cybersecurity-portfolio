from reproduce import run_scenarios


def test_expected_statuses():
    result = {topic: [status for _, status, _ in blocks] for topic, blocks in run_scenarios().items()}
    assert result == {"IDOR": [200, 200, 401, 404, 404], "CSRF": [200, 403, 403, 200]}
