import pytest

from core.analyzer import analyze_password
from core.recommendation import generate_recommendations


def test_weak_password_recommendations():
    report = analyze_password("password123")

    result = report["recommendation_report"]

    assert result["score"] <= 1
    assert result["total_findings"] > 0
    assert len(result["recommendations"]) > 0


def test_common_password_detection():
    report = analyze_password("password123")

    result = report["recommendation_report"]

    titles = [item["title"] for item in result["findings"]]

    assert "Common password detected" in titles


def test_sequential_password_recommendation():
    report = analyze_password("Hello12345!")

    result = report["recommendation_report"]

    titles = [item["title"] for item in result["findings"]]

    assert "Sequential pattern detected" in titles


def test_repeated_character_recommendation():
    report = analyze_password("aaaSecurePass!")

    result = report["recommendation_report"]

    titles = [item["title"] for item in result["findings"]]

    assert "Repeated characters detected" in titles


def test_recommendation_report_structure():
    report = analyze_password("RandomExample!928")

    result = report["recommendation_report"]

    assert "strength" in result
    assert "score" in result
    assert "summary" in result
    assert "findings" in result
    assert "recommendations" in result


def test_invalid_report_type():
    with pytest.raises(TypeError):
        generate_recommendations("invalid")


def test_invalid_report_score():
    with pytest.raises(ValueError):
        generate_recommendations({
            "zxcvbn_score": 8,
            "password_length": 12,
            "character_analysis": {},
            "pattern_analysis": {}
        })
