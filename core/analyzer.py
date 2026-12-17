"""
SecurePass - Password Analysis Engine

This module performs:
1. Password character analysis
2. Password pattern detection
3. Entropy estimation
4. zxcvbn password strength evaluation
5. Strength classification
6. Personalized security recommendations

Passwords are analyzed in memory and are not stored.
"""

from zxcvbn import zxcvbn

from core.entropy import calculate_entropy

from core.pattern_detector import (
    detect_repeated_characters,
    detect_sequential_patterns,
    detect_keyboard_patterns,
    detect_common_password
)

from core.recommendation import generate_recommendations


def analyze_password(password):
    """
    Main SecurePass password analysis function.

    Parameters:
        password (str): Password submitted for analysis.

    Returns:
        dict: Complete password security analysis report.
    """

    # ---------------------------------
    # 1. Input validation
    # ---------------------------------

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not password:
        raise ValueError("Password cannot be empty.")

    if len(password) > 1024:
        raise ValueError(
            "Password exceeds the allowed analysis length."
        )

    # ---------------------------------
    # 2. Character analysis
    # ---------------------------------

    length = len(password)

    has_lowercase = any(c.islower() for c in password)

    has_uppercase = any(c.isupper() for c in password)

    has_digits = any(c.isdigit() for c in password)

    has_special = any(
        not c.isalnum() and not c.isspace()
        for c in password
    )

    has_whitespace = any(c.isspace() for c in password)

    character_types = sum([
        has_lowercase,
        has_uppercase,
        has_digits,
        has_special
    ])

    # ---------------------------------
    # 3. Password pattern detection
    # ---------------------------------

    repeated = detect_repeated_characters(password)

    sequential = detect_sequential_patterns(password)

    keyboard = detect_keyboard_patterns(password)

    common = detect_common_password(password)

    # ---------------------------------
    # 4. Entropy estimation
    # ---------------------------------

    entropy = calculate_entropy(password)

    # ---------------------------------
    # 5. zxcvbn password analysis
    # ---------------------------------

    zxcvbn_result = zxcvbn(password)

    zxcvbn_score = zxcvbn_result["score"]

    crack_time = zxcvbn_result[
        "crack_times_display"
    ]["offline_slow_hashing_1e4_per_second"]

    feedback = zxcvbn_result["feedback"]

    # ---------------------------------
    # 6. Strength classification
    # ---------------------------------

    strength_levels = {
        0: "Very Weak",
        1: "Weak",
        2: "Moderate",
        3: "Strong",
        4: "Very Strong"
    }

    strength = strength_levels[zxcvbn_score]

    # ---------------------------------
    # 7. Create initial analysis report
    # ---------------------------------

    report = {

        "password_length": length,

        "character_analysis": {
            "lowercase": has_lowercase,
            "uppercase": has_uppercase,
            "digits": has_digits,
            "special_characters": has_special,
            "whitespace": has_whitespace,
            "character_types": character_types
        },

        "pattern_analysis": {
            "repeated_characters": repeated,
            "sequential_patterns": sequential,
            "keyboard_patterns": keyboard,
            "common_password": common
        },

        "entropy_bits": entropy,

        "zxcvbn_score": zxcvbn_score,

        "strength": strength,

        "estimated_crack_time": crack_time,

        "zxcvbn_feedback": feedback
    }

    # ---------------------------------
    # 8. Generate security recommendations
    # ---------------------------------

    recommendation_report = generate_recommendations(report)

    # Add recommendations to the main report
    report["recommendation_report"] = recommendation_report

    # ---------------------------------
    # 9. Return complete analysis report
    # ---------------------------------

    return report
