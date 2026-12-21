"""Build one self-contained deck file (fonts and logo inlined as base64), for sending as a single file.

usage (from the repo root): python3 presentation/tools/build_standalone.py [out.html]
default output: presentation/dist/ground-zero-deck.html  (dist/ is git-ignored)
"""
import base64, pathlib, re, sys

root = pathlib.Path(__file__).resolve().parent.parent
out = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else root / "dist" / "ground-zero-deck.html"
s = (root / "index.html").read_text(encoding="utf8")
css = (root / "assets" / "fonts.css").read_text(encoding="utf8")
b64 = lambda p: base64.b64encode(p.read_bytes()).decode()
css = re.sub(r"url\('fonts/([^']+)'\)", lambda m: f"url(data:font/woff2;base64,{b64(root / 'assets' / 'fonts' / m.group(1))})", css)
link = '<link rel="stylesheet" href="assets/fonts.css">'
assert s.count(link) == 1
s = s.replace(link, "<style>" + css + "</style>")
s = s.replace('src="assets/logo.png"', f'src="data:image/png;base64,{b64(root / "assets" / "logo.png")}"')
assert "url('fonts/" not in s and 'src="assets/logo' not in s
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(s, encoding="utf8")
print(f"{out}  {out.stat().st_size // 1024} KB")
