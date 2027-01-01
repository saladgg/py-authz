import pytest

from py_authz.utils.breaker import CircuitBreaker


def test_opens_after_consecutive_failures_and_lets_one_probe_through():
    now = [0.0]
    breaker = CircuitBreaker(threshold=2, cooldown=5, clock=lambda: now[0])
    assert breaker.failure() is False
    breaker.success()  # not in a row any more
    assert breaker.failure() is False
    assert breaker.allow()
    assert breaker.failure() is True
    assert not breaker.allow()
    assert breaker.failure() is False  # already open

    now[0] = 5
    assert breaker.allow()
    assert not breaker.allow()  # one probe at a time
    breaker.success()
    assert breaker.allow()


@pytest.mark.parametrize("kwargs", [{"threshold": 0}, {"cooldown": 0}])
def test_rejects_useless_settings(kwargs):
    with pytest.raises(ValueError, match="positive"):
        CircuitBreaker(**kwargs)
