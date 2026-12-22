"""Self-check for the keyspace calculator. Run: python test_keyspace.py"""
from keyspace import token_space, rule_keyspace, VALID_DDMM, YEAR_SPAN

# name field: all guesses when unknown, one when known
assert token_space("NAME4", name_known=False) == 26 ** 4
assert token_space("NAME4", name_known=True) == 1

# date / digit fields are independent of the name
assert token_space("DDMM", False) == 366
assert token_space("DDMMYYYY", False) == VALID_DDMM * YEAR_SPAN
assert token_space("DIGITS5", False) == 100_000
assert token_space("PAN", False) == 26 ** 6 * 10 ** 4

# a rule is the product; only the NAME part collapses when the name is known
assert rule_keyspace("NAME4 DDMM", name_known=True) == 366
assert rule_keyspace("NAME4 DDMM", name_known=False) == 26 ** 4 * 366

# unknown tokens and empty rules are rejected, not silently counted as 1
def rejects(fn, arg):
    try:
        fn(arg, False)
        return False
    except ValueError:
        return True

assert rejects(token_space, "WAT3")       # unknown token
assert rejects(rule_keyspace, "")         # empty rule

print("ok")
