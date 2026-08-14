
from app.analyzer import analyze_log, generate_demo_log

def test_demo_detects_bruteforce():
    result = analyze_log(generate_demo_log())
    types = {a["type"] for a in result["alerts"]}
    assert "Brute-force candidate" in types

def test_demo_detects_success_after_failures():
    result = analyze_log(generate_demo_log())
    types = {a["type"] for a in result["alerts"]}
    assert "Success after repeated failures" in types

def test_summary_counts():
    result = analyze_log(generate_demo_log())
    assert result["summary"]["failed_logins"] > 0
    assert result["summary"]["successful_logins"] > 0
