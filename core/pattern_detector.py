
import re


# Common passwords for initial local detection.
# This is a small starter list, not a complete dictionary.
COMMON_PASSWORDS = {
    "password",
    "password123",
    "admin",
    "admin123",
    "123456",
    "12345678",
    "qwerty",
    "qwerty123",
    "letmein",
    "welcome",
    "iloveyou",
    "abc123",
    "changeme"
}


KEYBOARD_PATTERNS = [
    "qwerty",
    "asdf",
    "zxcv",
    "12345",
    "09876"
]


def detect_repeated_characters(password):
    """
    Detect three or more consecutive identical characters.
    """

    matches = re.findall(r"(.)\1{2,}", password)

    return len(matches) > 0


def detect_sequential_patterns(password):
    """
    Detect common ascending and descending sequences.
    """

    sequences = [
        "abcdefghijklmnopqrstuvwxyz",
        "0123456789"
    ]

    password_lower = password.lower()

    for sequence in sequences:
        for i in range(len(sequence) - 2):
            ascending = sequence[i:i + 3]
            descending = ascending[::-1]

            if ascending in password_lower:
                return True

            if descending in password_lower:
                return True

    return False


def detect_keyboard_patterns(password):
    """
    Detect common keyboard sequences.
    """

    password_lower = password.lower()

    for pattern in KEYBOARD_PATTERNS:
        if pattern in password_lower:
            return True

    return False


def detect_common_password(password):
    """
    Detect passwords present in our starter dictionary.

    Case-insensitive comparison is used.
    """

    return password.casefold() in COMMON_PASSWORDS

