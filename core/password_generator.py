
"""
SecurePass - Cryptographically Secure Password Generator

Features:
- Custom password length
- Uppercase characters
- Lowercase characters
- Numbers
- Special characters
- Cryptographically secure randomness
- Character category validation

Passwords are generated in memory and are not stored.
"""

import secrets
import string


# -----------------------------------------
# CHARACTER SETS
# -----------------------------------------

UPPERCASE = string.ascii_uppercase

LOWERCASE = string.ascii_lowercase

DIGITS = string.digits

SPECIAL_CHARACTERS = "!@#$%^&*()-_=+[]{};:,.?/"

# Maximum supported password length
MAX_PASSWORD_LENGTH = 128


# -----------------------------------------
# PASSWORD GENERATOR
# -----------------------------------------

def generate_password(
    length=20,
    use_uppercase=True,
    use_lowercase=True,
    use_digits=True,
    use_symbols=True
):
    """
    Generate a cryptographically secure password.

    Parameters:
        length (int): Desired password length.
        use_uppercase (bool): Include uppercase characters.
        use_lowercase (bool): Include lowercase characters.
        use_digits (bool): Include numeric characters.
        use_symbols (bool): Include special characters.

    Returns:
        str: Generated password.

    Raises:
        TypeError: If input types are invalid.
        ValueError: If password settings are invalid.
    """

    # ---------------------------------
    # 1. Validate password length
    # ---------------------------------

    if not isinstance(length, int) or isinstance(length, bool):
        raise TypeError("Password length must be an integer.")

    if length < 8:
        raise ValueError(
            "Password length must be at least 8 characters."
        )

    if length > MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"Password length cannot exceed {MAX_PASSWORD_LENGTH} characters."
        )

    # ---------------------------------
    # 2. Validate character options
    # ---------------------------------

    options = [
        use_uppercase,
        use_lowercase,
        use_digits,
        use_symbols
    ]

    if not all(isinstance(option, bool) for option in options):
        raise TypeError("Character options must be True or False.")

    # ---------------------------------
    # 3. Build selected character sets
    # ---------------------------------

    character_sets = []

    if use_uppercase:
        character_sets.append(UPPERCASE)

    if use_lowercase:
        character_sets.append(LOWERCASE)

    if use_digits:
        character_sets.append(DIGITS)

    if use_symbols:
        character_sets.append(SPECIAL_CHARACTERS)

    if not character_sets:
        raise ValueError(
            "Select at least one character category."
        )

    # ---------------------------------
    # 4. Validate selected categories
    # ---------------------------------

    if length < len(character_sets):
        raise ValueError(
            "Password length is too short for the selected categories."
        )

    # Combine selected character sets
    all_characters = "".join(character_sets)

    # ---------------------------------
    # 5. Guarantee one character
    #    from each selected category
    # ---------------------------------

    password_characters = []

    for character_set in character_sets:

        password_characters.append(
            secrets.choice(character_set)
        )

    # ---------------------------------
    # 6. Generate remaining characters
    # ---------------------------------

    remaining_length = length - len(password_characters)

    for _ in range(remaining_length):

        password_characters.append(
            secrets.choice(all_characters)
        )

    # ---------------------------------
    # 7. Securely shuffle characters
    # ---------------------------------

    secrets.SystemRandom().shuffle(password_characters)

    # ---------------------------------
    # 8. Return generated password
    # ---------------------------------

    return "".join(password_characters)


# -----------------------------------------
# PASSWORD CATEGORY VALIDATOR
# -----------------------------------------

def validate_generated_password(
    password,
    use_uppercase=True,
    use_lowercase=True,
    use_digits=True,
    use_symbols=True
):
    """
    Verify that a generated password contains
    all requested character categories.

    Returns:
        bool: True if all selected categories exist.
    """

    if not isinstance(password, str):
        raise TypeError("Password must be a string.")

    if not all(
        isinstance(option, bool)
        for option in [
            use_uppercase,
            use_lowercase,
            use_digits,
            use_symbols
        ]
    ):
        raise TypeError("Character options must be True or False.")

    if not password:
        return False

    checks = []

    if use_uppercase:
        checks.append(any(c in UPPERCASE for c in password))

    if use_lowercase:
        checks.append(any(c in LOWERCASE for c in password))

    if use_digits:
        checks.append(any(c in DIGITS for c in password))

    if use_symbols:
        checks.append(any(c in SPECIAL_CHARACTERS for c in password))

    return all(checks) if checks else False
