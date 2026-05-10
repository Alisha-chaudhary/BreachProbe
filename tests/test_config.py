# tests/test_config.py
def test_thresholds_sum_to_100():
    assert sum([
        config.WEIGHT_BREACH,
        config.WEIGHT_PATTERN,
        config.WEIGHT_FREQUENCY
    ]) == 1.0
