# Diagram scripts

These scripts draw every diagram in `docs/diagrams/` in one style, as a draw.io file and a PNG. They live on the `diagram-tools` branch only, so `main` holds no code.

| Script | Draws |
|---|---|
| `gen.py` | The shared drawing helper: boxes, lanes, bars, icons, palettes. Not run directly |
| `render.py` | Turns a draw.io file into an SVG. Called by `gen.py` |
| `deck.py` | `agents-deck` |
| `more.py` | `time-plan`, `team-tasks`, `run-order`, `claim-lifecycle`, `trust-design`, `what-we-bring`, `demo-scenarios`, `splunk`, `autonomy` |
| `steps.py` | `step-00` to `step-17` |
| `dataflow.py` | `data-flow` |
| `mkdocs.py` | `docs/03-steps.md`, from the texts in `steps.py` |

Run from this folder: `python deck.py`, `python more.py`, `python steps.py`, `python mkdocs.py`. Output goes to `docs/diagrams/` and `docs/03-steps.md` of this checkout.

Needs Python 3 with the packages `cairosvg` and `Pillow`. On Windows `cairosvg` also needs the Cairo library. The Inter font is in `fonts/`. `style-source.drawio` holds the icons and the style.

To change a diagram, edit its text in the script, run the script, look at the PNG, then copy the changed files in `docs/diagrams/` to `main`.
