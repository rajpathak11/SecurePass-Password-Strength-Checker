import pytest

from core.password_generator import (
    generate_password,
    validate_generated_password
)


def test_default_password_length():
    password = generate_password()

    assert len(password) == 20


def test_custom_password_length():
    password = generate_password(length=32)

    assert len(password) == 32


def test_all_character_categories():
    password = generate_password(length=24)

    assert validate_generated_password(password)


def test_uppercase_only():
    password = generate_password(
        length=12,
        use_uppercase=True,
        use_lowercase=False,
        use_digits=False,
        use_symbols=False
    )

    assert password.isupper()
    assert password.isalpha()


def test_digits_only():
    password = generate_password(
        length=12,
        use_uppercase=False,
        use_lowercase=False,
        use_digits=True,
        use_symbols=False
    )

    assert password.isdigit()


def test_lowercase_only():
    password = generate_password(
        length=12,
        use_uppercase=False,
        use_lowercase=True,
        use_digits=False,
        use_symbols=False
    )

    assert password.islower()
    assert password.isalpha()


def test_special_characters_enabled():
    password = generate_password(length=20)

    assert any(
        character in "!@#$%^&*()-_=+[]{};:,.?/"
        for character in password
    )


def test_minimum_length_validation():
    with pytest.raises(ValueError):
        generate_password(length=7)


def test_maximum_length_validation():
    with pytest.raises(ValueError):
        generate_password(length=129)


def test_no_category_selected():
    with pytest.raises(ValueError):
        generate_password(
            use_uppercase=False,
            use_lowercase=False,
            use_digits=False,
            use_symbols=False
        )


def test_invalid_length_type():
    with pytest.raises(TypeError):
        generate_password(length="20")


def test_invalid_character_option():
    with pytest.raises(TypeError):
        generate_password(use_uppercase="yes")


def test_category_validation():
    password = generate_password(length=20)

    assert validate_generated_password(
        password,
        use_uppercase=True,
        use_lowercase=True,
        use_digits=True,
        use_symbols=True
    )


def test_empty_password_validation():
    assert not validate_generated_password("")


def test_invalid_validator_input():
    with pytest.raises(TypeError):
        validate_generated_password(None)
