"""
SecurePass - Password Recommendation Engine

Analyzes the report produced by the password analyzer
and provides personalized security recommendations.
"""


def generate_recommendations(analysis_report):
    """
    Generate recommendations based on password weaknesses.

    Parameters:
        analysis_report (dict): Output from analyze_password()

    Returns:
        dict: Findings, recommendations and security summary.
    """

    if not isinstance(analysis_report, dict):
        raise TypeError("Analysis report must be a dictionary.")

    character = analysis_report.get("character_analysis", {})
    patterns = analysis_report.get("pattern_analysis", {})

    if not isinstance(character, dict) or not isinstance(patterns, dict):
        raise ValueError("Invalid analysis report structure.")

    score = analysis_report.get("zxcvbn_score", 0)
    length = analysis_report.get("password_length", 0)

    if not isinstance(score, int) or isinstance(score, bool):
        raise ValueError("Invalid password strength score.")

    if score not in range(5):
        raise ValueError("Password strength score must be between 0 and 4.")

    if not isinstance(length, int) or isinstance(length, bool) or length < 1:
        raise ValueError("Invalid password length.")

    findings = []
    recommendations = []

    def add_finding(severity, title, explanation, action):
        findings.append({
            "severity": severity,
            "title": title,
            "explanation": explanation,
            "recommendation": action
        })

        recommendations.append(action)

    # -----------------------------------------
    # 1. Password length assessment
    # -----------------------------------------

    if length < 8:
        add_finding(
            "critical",
            "Very short password",
            "The password contains fewer than 8 characters.",
            "Replace it with a substantially longer password or "
            "a memorable passphrase containing at least 15 characters."
        )

    elif length < 12:
        add_finding(
            "high",
            "Password length needs improvement",
            "The password is shorter than our recommended 12-character "
            "baseline for this project.",
            "Increase the password length. Prefer a unique passphrase "
            "or a randomly generated password."
        )

    elif length < 15:
        add_finding(
            "medium",
            "Consider a longer password",
            "The password has a reasonable length but can be improved.",
            "Consider using 15 or more characters, particularly "
            "for important accounts."
        )

    # -----------------------------------------
    # 2. Common password detection
    # -----------------------------------------

    if patterns.get("common_password", False):
        add_finding(
            "critical",
            "Common password detected",
            "The password matches an entry in the local common-password list.",
            "Avoid common passwords and use a unique, randomly generated "
            "password or an unrelated passphrase."
        )

    # -----------------------------------------
    # 3. Repeated character detection
    # -----------------------------------------

    if patterns.get("repeated_characters", False):
        add_finding(
            "medium",
            "Repeated characters detected",
            "The password contains three or more consecutive identical "
            "characters.",
            "Avoid repeated-character sequences and use less predictable "
            "combinations."
        )

    # -----------------------------------------
    # 4. Sequential pattern detection
    # -----------------------------------------

    if patterns.get("sequential_patterns", False):
        add_finding(
            "high",
            "Sequential pattern detected",
            "The password contains a predictable ascending or descending "
            "letter or number sequence.",
            "Avoid sequences such as 12345, 98765 or abcde."
        )

    # -----------------------------------------
    # 5. Keyboard pattern detection
    # -----------------------------------------

    if patterns.get("keyboard_patterns", False):
        add_finding(
            "high",
            "Keyboard pattern detected",
            "The password contains a recognizable keyboard sequence.",
            "Avoid keyboard patterns such as qwerty and asdf."
        )

    # -----------------------------------------
    # 6. Character diversity assessment
    # -----------------------------------------

    if not character.get("uppercase", False):
        add_finding(
            "low",
            "No uppercase characters",
            "The password does not contain uppercase letters.",
            "Consider using varied character types if they help "
            "make the password less predictable."
        )

    if not character.get("lowercase", False):
        add_finding(
            "low",
            "No lowercase characters",
            "The password does not contain lowercase letters.",
            "Consider using lowercase letters in a varied password."
        )

    if not character.get("digits", False):
        add_finding(
            "low",
            "No numeric characters",
            "The password does not contain numbers.",
            "Consider adding numbers when doing so does not create "
            "a predictable pattern."
        )

    if not character.get("special_characters", False):
        add_finding(
            "low",
            "No special characters",
            "The password does not contain special characters.",
            "Consider special characters when supported by the website. "
            "Length and unpredictability remain more important."
        )

    # -----------------------------------------
    # 7. zxcvbn feedback integration
    # -----------------------------------------

    feedback = analysis_report.get("zxcvbn_feedback", {})

    if isinstance(feedback, dict):
        warning = feedback.get("warning")

        if warning:
            add_finding(
                "high",
                "Predictability warning",
                str(warning),
                "Avoid predictable password construction and choose "
                "a more unpredictable password."
            )

        suggestions = feedback.get("suggestions", [])

        if isinstance(suggestions, list):
            for suggestion in suggestions:
                if isinstance(suggestion, str) and suggestion.strip():
                    action = (
                        "Password estimator suggestion: "
                        + suggestion.strip()
                    )

                    if action not in recommendations:
                        recommendations.append(action)

    # -----------------------------------------
    # 8. Overall assessment
    # -----------------------------------------

    strength_levels = {
        0: "Very Weak",
        1: "Weak",
        2: "Moderate",
        3: "Strong",
        4: "Very Strong"
    }

    strength = strength_levels[score]

    if score <= 1:
        summary = "Password requires significant improvement."
    elif score == 2:
        summary = "Password has moderate strength. Further improvement is recommended."
    elif score == 3:
        summary = "Password has good estimated strength. Review the findings below."
    else:
        summary = "Password has very good estimated strength. Keep it unique and secure."

    # Avoid duplicate recommendation messages
    recommendations = list(dict.fromkeys(recommendations))

    if not recommendations:
        recommendations.append(
            "Continue using a unique password and never reuse it "
            "across multiple accounts."
        )

    return {
        "strength": strength,
        "score": score,
        "summary": summary,
        "total_findings": len(findings),
        "findings": findings,
        "recommendations": recommendations
    }

