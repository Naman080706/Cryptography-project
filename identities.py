"""Synthetic test identities (FR-3).

Invented data only -- no real name, DOB, PAN, Aadhaar, account or mobile is ever
used (PRD §10). Deterministic: the same seed yields the same identities, so every
result is reproducible (NFR).
"""
import datetime
import random
import string
from dataclasses import dataclass

SEED = 20261222

# Invented name pools. Any resemblance to a real person is coincidental.
FIRST = ["PRIYA", "ROHAN", "AARAV", "ANITA", "VIKRAM",
         "MEERA", "KARAN", "SNEHA", "ARJUN", "DIVYA"]
LAST = ["SHARMA", "VERMA", "NAIR", "REDDY", "GUPTA",
        "IYER", "KHAN", "BOSE", "MEHTA", "RAO"]


@dataclass(frozen=True)
class Identity:
    id: str
    name: str            # "PRIYA SHARMA"
    dob: datetime.date
    pan: str             # AAAAA9999A
    mobile: str          # 10 digits, first in 6-9
    account: str         # 11 digits
    customer_id: str     # 8 uppercase alphanumerics


def _digits(rng, n):
    return "".join(rng.choice(string.digits) for _ in range(n))


def generate_identities(n=3, seed=SEED):
    rng = random.Random(seed)
    out = []
    for i in range(n):
        y, m, d = rng.randint(1940, 2006), rng.randint(1, 12), rng.randint(1, 28)
        out.append(Identity(
            id=f"synth{i:02d}",
            name=f"{rng.choice(FIRST)} {rng.choice(LAST)}",
            dob=datetime.date(y, m, d),             # day<=28: always a valid date
            pan="".join(rng.choice(string.ascii_uppercase) for _ in range(5))
                + _digits(rng, 4) + rng.choice(string.ascii_uppercase),
            mobile=rng.choice("6789") + _digits(rng, 9),
            account=_digits(rng, 11),
            customer_id="".join(rng.choice(string.ascii_uppercase + string.digits)
                                for _ in range(8)),
        ))
    return out


if __name__ == "__main__":
    for i in generate_identities():
        print(i)
