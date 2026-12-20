def calculate_risk(severity, count):
    severity_score = (4 - severity) * 20
    frequency_score = min(count * 10, 30)
    return min(severity_score + frequency_score, 100)

def test_risk_score():
    assert calculate_risk(2, 1) == 50

def test_risk_score_limit():
    assert calculate_risk(1, 10) == 90

def test_risk_score_low():
    assert calculate_risk(4, 1) == 10