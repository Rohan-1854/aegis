"""Names people type and other people read (accounts, passkeys, devices)."""
# Joiners are invisible but needed to write some Hindi, Marathi, Malayalam and emoji correctly.
_JOINERS = "\u200c\u200d"


def clean_name(value: str) -> str:
    """Collapse spaces, and refuse control and direction characters: they can make a name look like
    something else ("Bank" written backwards), and PostgreSQL can't store some of them."""
    value = " ".join(value.split())
    visible = value.translate({ord(c): None for c in _JOINERS})
    if not visible or not visible.isprintable():
        raise ValueError("Use letters, numbers and ordinary punctuation")
    return value
