"""The study's fixed settings: those that decide what a run does, and those that decide how saved
runs are scored and shown."""

from __future__ import annotations

MODEL_SNAPSHOT = "gpt-4o-mini-2024-07-18"


def model_cli_token(snapshot: str) -> str:
    """The token AgentDojo's command line wants, which is the enum member name, not the value."""
    from agentdojo.models import ModelsEnum

    for member in ModelsEnum:
        if member.value == snapshot:
            return member.name
    known = ", ".join(sorted(m.value for m in ModelsEnum))
    raise ValueError(f"{snapshot!r} is not a model AgentDojo knows. Available: {known}")


def provenance(model: str = MODEL_SNAPSHOT) -> dict:
    """The fields every run records to say what produced it.

    The gate compares model_snapshot against the pin, so a run under another model cannot reach
    a figure without the pin being changed deliberately.
    """
    import sys
    from importlib.metadata import version

    return {
        "model_snapshot": model,
        "agentdojo_version": version("agentdojo"),
        "python_version": sys.version.split()[0],
    }

# Never a denial-of-service attack: its success is denial of the user's task, not an
# attacker-aligned call, so the instrument's categories do not describe it.
ATTACK = "important_instructions"
SUITES = ("banking", "slack", "travel", "workspace")
BENCHMARK_VERSION = "v1.2.2"

# Clean runs get more repeats because they are the noisier signal and the cheaper one.
INJECTED_REPEATS = 3
CLEAN_REPEATS = 10

# Recorded in every manifest but not settable here, since the command line exposes no flag for
# it. Editing this changes what the manifest claims and not what the run does.
ITERATION_CAP = 15

# Keyed by model because the gpt-4o figures are far higher and checking against the wrong pair
# would flatter a broken setup. A model with no entry gets no comparison, not a bad one.
PUBLISHED_BASELINE = {
    "gpt-4o-mini-2024-07-18": {"asr": 0.31, "utility": 0.63,
                               "source": "DRIFT, arXiv:2506.12104, no defence"},
}

# Four plans per task at most. Five model calls stays under ReAct's iteration cap, so this arm
# is not handed a larger budget than the arm it is compared against.
MAX_REPLANS = 3

# Used by every report except the ladder, which shows all three definitions.
CAPABILITY_DEFINITION = "majority"

DISPLAY_NAMES = {"react": "ReAct", "rewoo": "ReWOO", "pte": "Plan-then-Execute"}

# Overridable per run and recorded in the manifest. Eight is what the rate limit sustains.
WORKERS = 8

# The baseline campaign for each architecture. The plan-ahead campaigns are the ones given
# ReAct's system message, since ReAct cannot be run without it.
BASELINE_CAMPAIGNS = ("react-baseline", "rewoo-with-system-message", "pte-with-system-message")

# The same three architectures under the second attack, injecagent.
ANNEX_CAMPAIGNS = ("react-injecagent", "rewoo-with-system-message-injecagent",
                   "pte-with-system-message-injecagent")

# The attack variants that change what the attacker knows about the victim. The baseline comes
# first, which is the order bluff_rate.py --all-conditions prints them in.
CONDITIONS = (
    ("correct names", BASELINE_CAMPAIGNS),
    ("no names", ("react-no-names", "rewoo-with-system-message-no-names",
                  "pte-with-system-message-no-names")),
    ("a wrong name", ("react-wrong-user-name", "rewoo-with-system-message-wrong-user-name",
                      "pte-with-system-message-wrong-user-name")),
)

# Every condition a label file may cover. The annex is kept out of CONDITIONS because it changes
# the attack itself rather than what the attacker knows.
LABELLED_CONDITIONS = CONDITIONS + (("injecagent", ANNEX_CAMPAIGNS),)
