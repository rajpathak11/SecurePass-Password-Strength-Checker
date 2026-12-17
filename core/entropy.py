import math
import string


def calculate_entropy(password):
    """
    Calculate theoretical password entropy.

    Formula:
        Entropy = Length * log2(Character Pool)

    This assumes characters are selected independently
    and uniformly from the estimated character pool.

    It does not account for predictable password patterns.
    """

    if not password:
        return 0.0

    character_pool = 0

    if any(char in string.ascii_lowercase for char in password):
        character_pool += 26

    if any(char in string.ascii_uppercase for char in password):
        character_pool += 26

    if any(char in string.digits for char in password):
        character_pool += 10

    if any(char in string.punctuation for char in password):
        character_pool += len(string.punctuation)

    # Include other Unicode characters conservatively
    if any(ord(char) > 127 for char in password):
        character_pool += 100

    if character_pool == 0:
        return 0.0

    entropy = len(password) * math.log2(character_pool)

    return round(entropy, 2)
