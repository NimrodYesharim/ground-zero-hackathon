"""Builds Ground Zero diagrams as draw.io files in the style of the repo's full-flow diagram."""
import xml.etree.ElementTree as ET, re, sys, os, subprocess

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'style-source.drawio')
_cells = {c.get('id'): c for c in ET.parse(SRC).getroot().findall('.//mxCell')}
def icon_uri(name):
    st = _cells[name + '_i'].get('style')
    return re.search(r'image=(data:image/svg\+xml,[A-Za-z0-9+/=]+)', st).group(1)

GRAY = '#6b7785'
PAL = {  # box fill, box stroke, lane header fill, lane stroke
    'gray':   ('#f2f4f6', '#aeb8c3', '#eef1f4', '#c3ccd5'),
    'blue':   ('#eaf3fc', '#a9c8e8', '#e3eefa', '#a9c8e8'),
    'purple': ('#eeeffc', '#b9bfe8', '#ecedfb', '#b9bfe8'),
    'green':  ('#ebf6ed', '#a6d4ad', '#e4f3e7', '#a6d4ad'),
    'teal':   ('#e7f5f3', '#9fd6cf', '#e2f3f1', '#9fd6cf'),
    'amber':  ('#fffaf0', '#e8c27a', '#fbf1dc', '#e8c27a'),
    'red':    ('#fdf2f2', '#e3a5a5', '#fcecec', '#e3a5a5'),
    'white':  ('#ffffff', '#9dbfe3', '#e3eefa', '#9dbfe3'),
}
EDGE = ('edgeStyle=orthogonalEdgeStyle;rounded=0;html=1;endArrow=classic;endFill=1;strokeColor=#4d5b6a;'
        'strokeWidth=1.5;fontSize=11;fontColor=#33404d;labelBackgroundColor=#ffffff;')

class D:
    def __init__(self, name, w, h):
        self.name, self.w, self.h = name, w, h
        self.cells = []; self.n = 0
    def _id(self, p='c'):
        self.n += 1; return f'{p}{self.n}'
    def v(self, value, style, x, y, w, h, parent='1', cid=None):
        cid = cid or self._id()
        self.cells.append(dict(id=cid, value=value, style=style, vertex='1', parent=parent, geo=(x, y, w, h)))
        return cid
    def e(self, src, dst, label='', extra='', points=None):
        cid = self._id('e')
        self.cells.append(dict(id=cid, value=label, style=EDGE + extra, edge='1', parent='1', source=src, target=dst, points=points))
        return cid
    # building blocks in the full-flow style
    def title(self, bold, rest):
        self.v(f'<b>{bold}</b>   <font color="{GRAY}">{rest}</font>', 'text;html=1;fontSize=22;align=left;verticalAlign=middle;fontColor=#1f2b38;', 20, 18, self.w - 40, 40)
    def zone(self, x, y, w, h, bold, rest, kind='mac'):
        fill, stroke, ic = ('#f5f6f8', '#aeb8c3', 'zMac') if kind == 'mac' else ('#f3f8fd', '#9dbfe3', 'zNet')
        self.v('', f'rounded=1;arcSize=1;whiteSpace=wrap;html=1;fillColor={fill};strokeColor={stroke};dashed=1;dashPattern=6 4;', x, y, w, h)
        self.v('', f'shape=image;html=1;imageAspect=1;aspect=fixed;image={icon_uri(ic)};', x + 18, y + 14, 22, 22)
        self.v(f'<b>{bold}</b>   <font color="{GRAY}">{rest}</font>', 'text;html=1;fontSize=15;align=left;verticalAlign=middle;fontColor=#1f2b38;', x + 48, y + 11, w - 60, 28)
    def lane(self, title, pal, x, y, w, h):
        _, _, lf, ls = PAL[pal]
        return self.v(title, f'swimlane;startSize=32;rounded=1;arcSize=3;html=1;fontStyle=1;fontSize=13;fontColor=#33404d;fillColor={lf};swimlaneFillColor=#ffffff;strokeColor={ls};align=left;spacingLeft=12;', x, y, w, h)
    def box(self, lane, title, sub, pal, icon, x, y, w, h=60, dashed=False):
        bf, bs, _, _ = PAL[pal]
        st = f'rounded=1;arcSize=10;whiteSpace=wrap;html=1;align=left;spacingLeft=46;fontSize=13;fontColor=#33404d;fillColor={bf};strokeColor={bs};' + ('dashed=1;' if dashed else '')
        b = self.v(f'<b>{title}</b><br><font style="font-size:11px" color="{GRAY}">{sub}</font>', st, x, y, w, h, parent=lane)
        self.v('', f'shape=image;html=1;imageAspect=1;aspect=fixed;image={icon_uri(icon)};', x + 13, y + (h - 24) / 2, 24, 24, parent=lane)
        return b
    def bar(self, kind, bold, rest, x, y, w, h=48):
        if kind == 'gk':
            st = 'rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=52;fontSize=13;arcSize=20;fontColor=#33404d;fillColor=#fdf3e1;strokeColor=#d9a441;strokeWidth=2;'; ic = 'gk'; col = GRAY
        elif kind == 'orch':
            st = 'rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=52;fontSize=13;arcSize=20;fontColor=#ffffff;fillColor=#2b6cb8;strokeColor=#1f5596;'; ic = 'orch'; col = '#d6e6f7'
        else:
            st = 'rounded=1;whiteSpace=wrap;html=1;align=left;spacingLeft=52;fontSize=13;fontColor=#33404d;fillColor=#ffffff;strokeColor=#aeb8c3;dashed=1;arcSize=30;'; ic = 'llm'; col = GRAY
        b = self.v(f'<b>{bold}</b>   <font color="{col}">{rest}</font>', st, x, y, w, h)
        self.v('', f'shape=image;html=1;imageAspect=1;aspect=fixed;image={icon_uri(ic)};', x + 16, y + (h - 24) / 2, 24, 24)
        return b
    def note(self, bold, rest, x, y, w, h=36, size=13):
        self.v(f'<font color="#33404d"><b>{bold}</b></font>   <font color="{GRAY}">{rest}</font>', f'text;html=1;fontSize={size};align=left;verticalAlign=middle;', x, y, w, h)
    def xml(self):
        mx = ET.Element('mxfile', host='app.diagrams.net')
        dg = ET.SubElement(mx, 'diagram', name=self.name, id='gz')
        m = ET.SubElement(dg, 'mxGraphModel', dx='1200', dy='800', grid='1', gridSize='10', guides='1', tooltips='1', connect='1', arrows='1', fold='1', page='1', pageScale='1', pageWidth=str(self.w), pageHeight=str(self.h), math='0', shadow='0', background='#ffffff')
        r = ET.SubElement(m, 'root'); ET.SubElement(r, 'mxCell', id='0'); ET.SubElement(r, 'mxCell', id='1', parent='0')
        for c in self.cells:
            a = {k: c[k] for k in ('id', 'value', 'style', 'parent') }
            if c.get('vertex'): a['vertex'] = '1'
            else: a.update(edge='1', source=c['source'], target=c['target'])
            el = ET.SubElement(r, 'mxCell', a)
            if c.get('vertex'):
                x, y, w, h = c['geo']
                ET.SubElement(el, 'mxGeometry', x=f'{x:g}', y=f'{y:g}', width=f'{w:g}', height=f'{h:g}', **{'as': 'geometry'})
            else:
                g = ET.SubElement(el, 'mxGeometry', relative='1', **{'as': 'geometry'})
                if c.get('points'):
                    arr = ET.SubElement(g, 'Array', **{'as': 'points'})
                    for px, py in c['points']: ET.SubElement(arr, 'mxPoint', x=f'{px:g}', y=f'{py:g}')
        ET.indent(mx)
        return ET.tostring(mx, encoding='unicode')

def save(d, outdir, stem, scale=2):
    os.makedirs(outdir, exist_ok=True)
    p = os.path.join(outdir, stem + '.drawio'); open(p, 'w').write(d.xml())
    render(p, os.path.join(outdir, stem + '.png'), scale)

def render(drawio, png, scale=2):
    import cairosvg
    svg = os.path.join(os.path.dirname(os.path.abspath(__file__)), '_tmp.svg')
    subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), 'render.py'), drawio, svg], check=True, stdout=subprocess.DEVNULL)
    cairosvg.svg2png(url=svg, write_to=png, scale=scale)

LW, GAP, BH, BG = 360, 120, 60, 16   # lane width, gap between lanes, box height, gap between boxes

def step_diagram(num, name, kind, purpose, reads, center, writes, pal, gk=None, model='', done='',
                 lanes=('Reads', 'The step', 'Writes'), arrows=('', '')):
    rows = max(len(reads), len(center), len(writes))
    body = rows * BH + (rows - 1) * BG
    lane_h = 32 + 22 + body + 22
    W = 40 + 3 * LW + 2 * GAP + 40
    y0 = 140
    y = y0 + lane_h + 22
    extras = []
    if gk: extras.append(('gk', 'Gatekeeper', gk))
    if model: extras.append(('llm', 'Model use', model))
    bars_h = len(extras) * 62
    H = y + bars_h + 44 + 30
    d = D(f'Step {num:02d} {name}', W, H)
    d.title(f'Step {num} · {name}', kind)
    d.zone(20, 76, W - 40, H - 76 - 20, 'Purpose', purpose)
    xs = [40, 40 + LW + GAP, 40 + 2 * (LW + GAP)]
    cols = [(lanes[0], 'gray', reads), (lanes[1], pal, center), (lanes[2], 'purple', writes)]
    lane_ids = []
    for (title, lp, boxes), x in zip(cols, xs):
        lid = d.lane(title, lp, x, y0, LW, lane_h); lane_ids.append(lid)
        content = len(boxes) * BH + (len(boxes) - 1) * BG
        oy = 32 + 22 + (body - content) / 2
        prev = None
        for i, b in enumerate(boxes):
            t, s, bp, ic = b[:4]; dashed = len(b) > 4 and b[4]
            bid = d.box(lid, t, s, bp, ic, 18, oy + i * (BH + BG), LW - 36, BH, dashed)
            if title == lanes[1] and prev: d.e(prev, bid)
            prev = bid
    d.e(lane_ids[0], lane_ids[1], arrows[0], 'exitX=1;exitY=0.5;entryX=0;entryY=0.5;')
    d.e(lane_ids[1], lane_ids[2], arrows[1], 'exitX=1;exitY=0.5;entryX=0;entryY=0.5;')
    for k, bold, rest in extras:
        d.bar(k, bold, rest, 40, y, W - 80); y += 62
    d.note('Done when', done, 46, y, W - 92, 40)
    return d

if __name__ == '__main__':
    out = sys.argv[1]
    render(SRC, os.path.join(out, 'test-full-flow.png'), 1)
