import pytest

from core.analyzer import analyze_password

from core.entropy import calculate_entropy

from core.pattern_detector import (
    detect_repeated_characters,
    detect_sequential_patterns,
    detect_keyboard_patterns,
    detect_common_password
)


def test_empty_password():
    with pytest.raises(ValueError):
        analyze_password("")


def test_invalid_password_type():
    with pytest.raises(TypeError):
        analyze_password(None)


def test_password_length():
    result = analyze_password("ExamplePass!9284")

    assert result["password_length"] == 16


def test_strength_score_range():
    result = analyze_password("ExamplePass!9284")

    assert 0 <= result["zxcvbn_score"] <= 4


def test_entropy_calculation():
    assert calculate_entropy("") == 0.0

    assert calculate_entropy("abcdef") > 0


def test_repeated_characters():
    assert detect_repeated_characters("aaaPassword")

    assert not detect_repeated_characters("SecurePass")


def test_sequential_patterns():
    assert detect_sequential_patterns("hello12345")

    assert not detect_sequential_patterns("xK9mP2vQ")


def test_keyboard_patterns():
    assert detect_keyboard_patterns("qwerty2026")

    assert not detect_keyboard_patterns("xK9mP2vQ")


def test_common_password():
    assert detect_common_password("password123")

    assert not detect_common_password("RandomExample!928")
