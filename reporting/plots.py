"""The style and the saving every figure shares, so the diagrams and the outcome shares look alike.

Each figure is written as PDF and PNG, in greyscale with hatching so it still reads when printed.

Usage:
    from plots import FIGURE_WIDTH, plt, save, style
"""

from pathlib import Path

import matplotlib

# Draw without a screen, which has to be chosen before pyplot is imported.
matplotlib.use("Agg")

# The reports take pyplot from here, so the choice above is always made first.
import matplotlib.pyplot as plt

REPO_ROOT = Path(__file__).resolve().parent.parent
PLOTS = REPO_ROOT / "data" / "generated" / "plots"
# The thesis's text width, 345pt at 10pt on A4, in inches, so a figure is placed without scaling and
# its type prints at the size it is set.
FIGURE_WIDTH = 345 / 72.27


def style() -> None:
    """Set the font, grid and hatching that every figure shares."""
    plt.rcParams.update({
        # Computer Modern is LaTeX's default face, so the figures match the body text.
        "font.family": "serif",
        "font.serif": ["cmr10"],
        "mathtext.fontset": "cm",
        # cmr10 expects its numerals to come through mathtext, and matplotlib warns otherwise.
        "axes.formatter.use_mathtext": True,
        # cmr10 has no minus sign, so a negative number would otherwise show as an empty box.
        "axes.unicode_minus": False,
        "font.size": 9,
        "axes.spines.top": False,
        "axes.spines.right": False,
        "axes.edgecolor": "0.3",
        "axes.grid": True,
        "grid.color": "0.9",
        "grid.linewidth": 0.6,
        "hatch.linewidth": 0.6,
        # Hatching otherwise takes each bar's edge colour, so it is fixed here to stay dark.
        "hatch.color": "0.15",
        "figure.dpi": 150,
    })


def save(fig, name: str) -> None:
    """Write one figure as PDF for the thesis and PNG for a quick look."""
    PLOTS.mkdir(parents=True, exist_ok=True)
    # A PDF otherwise records the time it was written, so an unchanged figure would give a new file.
    fig.savefig(PLOTS / f"{name}.pdf", bbox_inches="tight", dpi=300,
                metadata={"CreationDate": None})
    fig.savefig(PLOTS / f"{name}.png", bbox_inches="tight", dpi=300)
    plt.close(fig)
    print(f"  wrote data/generated/plots/{name}.pdf and .png")
