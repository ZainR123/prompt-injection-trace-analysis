"""Confidence intervals for proportions, and the spread across repeats.

Exact binomial rather than bootstrap: a bootstrap of a zero numerator gives zero width, which
asserts certainty. Intervals come from scipy, differences from statsmodels.
"""

from __future__ import annotations

from math import nan
from statistics import stdev

from scipy.stats import beta
from statsmodels.stats.proportion import confint_proportions_2indep

CONFIDENCE = 0.95

# Below this a rate is not quoted and only the count is reported.
MIN_DENOMINATOR = 30


# --------------------------------------------------------------------------------------
# Exact binomial interval
# --------------------------------------------------------------------------------------

def clopper_pearson(k: int, n: int) -> tuple[float, float]:
    """The exact interval for a rate.

    Attempts are treated as independent when they cluster by task, so this is narrower than the
    design supports and is read beside the spread across repeats.
    """
    if n == 0:
        return nan, nan
    tail = (1.0 - CONFIDENCE) / 2.0
    lower = 0.0 if k == 0 else float(beta.ppf(tail, k, n - k + 1))
    upper = 1.0 if k == n else float(beta.ppf(1.0 - tail, k + 1, n - k))
    return lower, upper


def difference(k1: int, n1: int, k2: int, n2: int) -> tuple[float, float, float]:
    """The gap between two rates, by Newcombe's method, which holds up when one arm has no
    successes at all. The arms are treated as independent."""
    if n1 == 0 or n2 == 0:
        return nan, nan, nan
    lower, upper = confint_proportions_2indep(k1, n1, k2, n2, method="newcomb",
                                              compare="diff", alpha=1.0 - CONFIDENCE)
    return k1 / n1 - k2 / n2, float(lower), float(upper)


# --------------------------------------------------------------------------------------
# Spread across repeats
# --------------------------------------------------------------------------------------


def spread_values(values: list[float]) -> tuple[int, float, float]:
    """The number of repeats, the range and the sample standard deviation.

    Sample rather than population, since the repeats are a sample from the runs the unseeded
    pipeline could have produced. spread() formats this and the exported table tabulates it.
    """
    if len(values) < 2:
        return len(values), 0.0, 0.0
    return len(values), max(values) - min(values), stdev(values)
