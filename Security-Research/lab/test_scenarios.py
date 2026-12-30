import pytest
from build_scenarios import CASES, execute


@pytest.mark.parametrize("case", CASES, ids=[c[1] for c in CASES])
def test_exploit_works_then_fix_blocks_it(case):
    _, _, handler, requests, check, *_ = case
    assert execute(handler, requests, check, False)[1]
    assert not execute(handler, requests, check, True)[1]


@pytest.mark.parametrize("case", [c for c in CASES if c[0] == "CSRF"], ids=lambda c: c[1])
def test_fix_still_allows_legitimate_request(case):
    import scenarios as sc
    state = sc.fresh()
    request = {"method": "POST", "path": "/email", "user": "alice",
               "headers": {"Content-Type": "application/json", "Referer": sc.APP + "/settings"},
               "body": {"email": "new@lab.invalid", "csrf_token": "tok-alice"},
               "raw": '{"email": "new@lab.invalid"}'}
    assert case[2](state, request, True)[0] == 200
