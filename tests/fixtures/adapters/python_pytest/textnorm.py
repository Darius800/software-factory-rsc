def normalize(value):
    """Trim surrounding whitespace and lower-case."""
    if not isinstance(value, str):
        raise TypeError("value must be a string")
    return value.strip().lower()
