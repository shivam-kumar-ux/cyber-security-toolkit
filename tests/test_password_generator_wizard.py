import re
import os
import sys

# Ensure we can import the project when running this test file directly.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules.password_checker import generate_password_from_parts



def test_length_clamped_and_generated():
    pwd = generate_password_from_parts(length=5, word_count=2, words=["apple", "rocket"], digits=["0", "1"], digit_count=1)
    assert 12 <= len(pwd) <= 32


def test_word_based_includes_word_chars():
    pwd = generate_password_from_parts(
        length=16,
        word_count=2,
        words=["cat", "dog"],
        digits=["0"],
        digit_count=1,
        symbols=["!"],
        symbol_count=1,
    )
    assert len(pwd) == 16
    assert "cat" in pwd or "dog" in pwd
    assert any(c.isdigit() for c in pwd)
    assert "!" in pwd


def test_groups_based_includes_group_char_and_symbol_if_requested():
    pwd = generate_password_from_parts(
        length=16,
        word_count=0,
        words=None,
        char_groups=["ABC", "xyz"],
        digits=["0"],
        digit_count=1,
        symbols=["!", "@"],
        symbol_count=1,
    )
    assert bool(re.search(r"[A-C]", pwd)) or bool(re.search(r"[x-z]", pwd))
    assert "!" in pwd or "@" in pwd

