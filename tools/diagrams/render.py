import sys, re, base64, math, html
from html.parser import HTMLParser
import xml.etree.ElementTree as ET
from PIL import ImageFont

SRC, OUT_SVG = sys.argv[1], sys.argv[2]
import os
FONT_REG=os.path.join(os.path.dirname(os.path.abspath(__file__)),'fonts','Inter-Regular.otf')
FONT_BOLD=os.path.join(os.path.dirname(os.path.abspath(__file__)),'fonts','Inter-Bold.otf')
FAMILY='Inter'
_fc={}
def font(size,bold):
    k=(size,bold)
    if k not in _fc: _fc[k]=ImageFont.truetype(FONT_BOLD if bold else FONT_REG, int(round(size*16)))
    return _fc[k]
def tw(s,size,bold): return font(size,bold).getlength(s)/16.0

root=ET.parse(SRC).getroot()
model=root.find('.//mxGraphModel')
W=float(model.get('pageWidth')); H=float(model.get('pageHeight'))
cells=[c for c in root.findall('.//mxCell')]
byid={c.get('id'):c for c in cells}
def style(c):
    d={}
    for p in (c.get('style') or '').split(';'):
        if not p: continue
        if p.startswith('image='): d['image']=p[6:]; continue
        if '=' in p: k,v=p.split('=',1); d[k]=v
        else: d[p]='1'
    return d
def absgeo(c):
    g=c.find('mxGeometry'); x=float(g.get('x',0)); y=float(g.get('y',0)); w=float(g.get('width',0)); h=float(g.get('height',0))
    p=byid.get(c.get('parent'))
    while p is not None and p.get('vertex')=='1':
        pg=p.find('mxGeometry'); x+=float(pg.get('x',0)); y+=float(pg.get('y',0)); p=byid.get(p.get('parent'))
    return x,y,w,h

class P(HTMLParser):
    def __init__(s,size,color,bold):
        super().__init__(); s.stack=[(size,color,bold)]; s.lines=[[]]
    def handle_starttag(s,tag,attrs):
        a=dict(attrs); size,color,bold=s.stack[-1]
        if tag=='br': s.lines.append([]); return
        if tag=='b': bold=True
        if tag=='font':
            if a.get('color'): color=a['color']
            m=re.search(r'font-size:\s*([\d.]+)px',a.get('style') or '')
            if m: size=float(m.group(1))
        s.stack.append((size,color,bold))
    def handle_endtag(s,tag):
        if tag in('b','font') and len(s.stack)>1: s.stack.pop()
    def handle_data(s,d):
        size,color,bold=s.stack[-1]; s.lines[-1].append((d,size,color,bold))
def parse_label(val,size,color,bold):
    p=P(size,color,bold); p.feed(val); p.close()
    out=[]
    for line in p.lines:
        # collapse whitespace across runs, split to words
        words=[]  # (text,size,color,bold,space_before)
        pending=False; first=True
        for d,sz,col,b in line:
            for tok in re.findall(r'\s+|\S+',d):
                if tok.isspace(): pending=True
                else:
                    words.append([tok,sz,col,b,pending and not first]); pending=False; first=False
        out.append(words)
    return out
def wrap(lines,maxw):
    res=[]
    for words in lines:
        cur=[]; curw=0
        for wd in words:
            t,sz,col,b,sp=wd
            sw=tw(' ',sz,b) if (sp and cur) else 0
            ww=tw(t,sz,b)
            if maxw and cur and curw+sw+ww>maxw:
                res.append(cur); cur=[[t,sz,col,b,False]]; curw=ww
            else:
                cur.append([t,sz,col,b,sp and bool(cur)]); curw+=sw+ww
        res.append(cur)
    return res
def line_w(line):
    return sum((tw(' ',sz,b) if sp else 0)+tw(t,sz,b) for t,sz,col,b,sp in line)
def esc(s): return html.escape(s,quote=True)
out=[]
def draw_text(val,x,y,w,h,st,default_bold=False,area=None):
    if not val: return
    size=float(st.get('fontSize',12)); color=st.get('fontColor','#000000')
    bold=default_bold or st.get('fontStyle')=='1'
    align=st.get('align','center'); valign=st.get('verticalAlign','middle')
    sl=float(st.get('spacingLeft',0)); sp=2.0
    ax,ay,aw,ah = area if area else (x,y,w,h)
    lines=parse_label(val,size,color,bold)
    maxw=(aw-sl-2*sp-2) if st.get('whiteSpace')=='wrap' else None
    lines=wrap(lines,maxw)
    lh=[1.2*max([wd[1] for wd in ln] or [size]) for ln in lines]
    tot=sum(lh)
    if valign=='top': ty=ay+sp+1
    elif valign=='bottom': ty=ay+ah-tot-sp
    else: ty=ay+(ah-tot)/2
    for ln,l in zip(lines,lh):
        lw=line_w(ln)
        if align=='left': tx=ax+sl+sp+1
        elif align=='right': tx=ax+aw-sp-lw
        else: tx=ax+sl/2+(aw-lw)/2
        msz=max([wd[1] for wd in ln] or [size])
        base=ty+l/2+msz*0.355
        runs=[]
        for t,sz,col,b,spc in ln:
            if runs and runs[-1][1:]==(sz,col,b): runs[-1][0]+=(' ' if spc else '')+t
            else: runs.append([(' ' if spc else '')+t,sz,col,b])
        spans=''.join(f'<tspan font-size="{sz:g}" font-weight="{"bold" if b else "normal"}" fill="{col}">{esc(t)}</tspan>' for t,sz,col,b in runs)
        out.append(f'<text x="{tx:.2f}" y="{base:.2f}" font-family="{FAMILY}" xml:space="preserve">{spans}</text>')
        ty+=l
def dash_attr(st,sw):
    if st.get('dashed')!='1': return ''
    pat=[float(v)*sw for v in st.get('dashPattern','3 3').split()]
    return ' stroke-dasharray="'+' '.join(f'{v:g}' for v in pat)+'"'
def rrect(x,y,w,h,r,fill,stroke,sw,dash=''):
    out.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{r:.2f}" ry="{r:.2f}" fill="{fill}" stroke="{stroke}" stroke-width="{sw:g}"{dash}/>')
def col(v,default='none'):
    return default if v in (None,'none','') else v
def draw_image(uri,x,y,w,h):
    m=re.match(r'data:image/svg\+xml(?:;base64)?,(.*)',uri)
    if not m: return
    data=m.group(1)
    try: svg=base64.b64decode(data).decode('utf-8')
    except Exception:
        from urllib.parse import unquote; svg=unquote(data)
    e=ET.fromstring(svg)
    vb=[float(v) for v in (e.get('viewBox') or f"0 0 {e.get('width',24)} {e.get('height',24)}").split()]
    s=min(w/vb[2],h/vb[3])
    attrs=' '.join(f'{k}="{esc(v)}"' for k,v in e.attrib.items() if k in('fill','stroke','stroke-width','stroke-linecap','stroke-linejoin','opacity'))
    inner=''
    for ch in e:
        txt=ET.tostring(ch,encoding='unicode')
        txt=re.sub(r'\sxmlns(:\w+)?="[^"]*"','',txt); txt=re.sub(r'<(/?)\w+:',r'<\1',txt)
        inner+=txt
    out.append(f'<g transform="translate({x-vb[0]*s:g},{y-vb[1]*s:g}) scale({s:g})" {attrs}>{inner}</g>')

def draw_vertex(c):
    st=style(c); x,y,w,h=absgeo(c); val=c.get('value') or ''
    sw=float(st.get('strokeWidth',1))
    if st.get('shape')=='image':
        draw_image(st.get('image',''),x,y,w,h); return
    if 'text' in st:
        draw_text(val,x,y,w,h,st); return
    if 'swimlane' in st:
        start=float(st.get('startSize',23)); f=float(st.get('arcSize',15))/100
        r=min(w/2,h/2,start*f*3) if st.get('rounded')=='1' else 0
        fill=col(st.get('fillColor'),'#ffffff'); body=col(st.get('swimlaneFillColor')); stroke=col(st.get('strokeColor'),'#000000')
        cid='clip_'+c.get('id')
        out.append(f'<clipPath id="{cid}"><rect x="{x:g}" y="{y:g}" width="{w:g}" height="{h:g}" rx="{r:.2f}" ry="{r:.2f}"/></clipPath>')
        if body!='none': rrect(x,y,w,h,r,body,'none',0)
        out.append(f'<rect x="{x:g}" y="{y:g}" width="{w:g}" height="{start:g}" fill="{fill}" clip-path="url(#{cid})"/>')
        out.append(f'<line x1="{x:g}" y1="{y+start:g}" x2="{x+w:g}" y2="{y+start:g}" stroke="{stroke}" stroke-width="{sw:g}"/>')
        rrect(x,y,w,h,r,'none',stroke,sw,dash_attr(st,sw))
        draw_text(val,x,y,w,h,st,area=(x,y,w,start)); return
    f=float(st.get('arcSize',15))/100
    r=min(w/2,h/2,min(w,h)*f) if st.get('rounded')=='1' else 0
    rrect(x,y,w,h,r,col(st.get('fillColor'),'#ffffff'),col(st.get('strokeColor'),'#000000'),sw,dash_attr(st,sw))
    draw_text(val,x,y,w,h,st)

def side(fx,fy):
    if fx==0: return 'W'
    if fx==1: return 'E'
    if fy==0: return 'N'
    if fy==1: return 'S'
    return None
def near(a,b): return abs(a-b)<0.6
def route(c):
    st=style(c); s=byid[c.get('source')]; t=byid[c.get('target')]
    sx,sy,sw_,sh=absgeo(s); tx,ty,tw_,th=absgeo(t)
    g=c.find('mxGeometry'); arr=g.find("Array[@as='points']"); wps=[(float(p.get('x')),float(p.get('y'))) for p in (arr.findall('mxPoint') if arr is not None else [])]
    if 'exitX' in st:
        ex,ey=float(st['exitX']),float(st['exitY']); a=(sx+ex*sw_,sy+ey*sh); sa=side(ex,ey)
    else: a=None
    if 'entryX' in st:
        nx,ny=float(st['entryX']),float(st['entryY']); b=(tx+nx*tw_,ty+ny*th); sb=side(nx,ny)
    else: b=None
    if a is None or b is None:
        scx,scy=sx+sw_/2,sy+sh/2; tcx,tcy=tx+tw_/2,ty+th/2
        # floating: choose facing sides
        if ty>=sy+sh or sy>=ty+th:   # vertical relation
            down = ty>=sy+sh
            ox=max(sx,tx); oe=min(sx+sw_,tx+tw_)
            px=(ox+oe)/2 if oe>ox else None
            a=(px if px is not None else scx, sy+sh if down else sy); sa='S' if down else 'N'
            b=(px if px is not None else tcx, ty if down else ty+th); sb='N' if down else 'S'
        else:
            right = tx>=sx+sw_
            oy=max(sy,ty); oe=min(sy+sh,ty+th)
            py=(oy+oe)/2 if oe>oy else None
            a=(sx+sw_ if right else sx, py if py is not None else scy); sa='E' if right else 'W'
            b=(tx if right else tx+tw_, py if py is not None else tcy); sb='W' if right else 'E'
    pts=[a]
    horiz = sa in ('E','W')
    if wps:
        cur=a
        seq=wps+[b]
        for i,p in enumerate(seq):
            last = i==len(seq)-1
            if near(cur[0],p[0]) or near(cur[1],p[1]):
                p=(cur[0] if near(cur[0],p[0]) else p[0], cur[1] if near(cur[1],p[1]) else p[1]) if not last else p
                if last and near(cur[0],p[0]) and len(pts)>1: pts[-1]=(p[0],pts[-1][1]); 
                if last and near(cur[1],p[1]) and len(pts)>1 and not near(cur[0],p[0]): pts[-1]=(pts[-1][0],p[1])
                horiz = not near(cur[1],p[1]) and near(cur[0],p[0]) and False or near(cur[1],p[1])
                pts.append(p); cur=p; horiz = not horiz
            else:
                if last: elbow=(p[0],cur[1]) if sb in('N','S') else (cur[0],p[1])
                else: elbow=(p[0],cur[1]) if horiz else (cur[0],p[1])
                pts.append(elbow); pts.append(p); cur=p
                horiz = near(elbow[0],p[0]) and False or (not near(elbow[1],p[1])) and False or (near(elbow[1],p[1]))
                horiz = not horiz
    else:
        ha=sa in('E','W'); hb=sb in('E','W')
        if abs(a[0]-b[0])<3 or abs(a[1]-b[1])<3:
            if abs(a[0]-b[0])<3: b=(a[0],b[1])
            else: b=(b[0],a[1])
            pts.append(b)
        elif ha and hb:
            mx=(a[0]+b[0])/2; pts+=[(mx,a[1]),(mx,b[1]),b]
        elif (not ha) and (not hb):
            my=(a[1]+b[1])/2; pts+=[(a[0],my),(b[0],my),b]
        elif ha: pts+=[(b[0],a[1]),b]
        else: pts+=[(a[0],b[1]),b]
    # drop duplicate points
    cl=[pts[0]]
    for p in pts[1:]:
        if not (near(p[0],cl[-1][0]) and near(p[1],cl[-1][1])): cl.append(p)
    return st,cl
def arrow(pe,prev,size,sw,color):
    dx,dy=pe[0]-prev[0],pe[1]-prev[1]; d=math.hypot(dx,dy) or 1; ux,uy=dx/d,dy/d
    eox,eoy=ux*sw*1.118,uy*sw*1.118
    UX,UY=ux*(size+sw),uy*(size+sw)
    pt=(pe[0]-eox,pe[1]-eoy)
    p1=(pt[0]-UX-UY/2,pt[1]-UY+UX/2); p2=(pt[0]-UX*0.75,pt[1]-UY*0.75); p3=(pt[0]+UY/2-UX,pt[1]-UY-UX/2)
    newend=(pe[0]-UX*0.75-eox,pe[1]-UY*0.75-eoy)
    poly=f'<path d="M{pt[0]:.2f},{pt[1]:.2f} L{p1[0]:.2f},{p1[1]:.2f} L{p2[0]:.2f},{p2[1]:.2f} L{p3[0]:.2f},{p3[1]:.2f} Z" fill="{color}" stroke="{color}" stroke-width="{sw:g}" stroke-linejoin="miter"/>'
    return newend,poly
def draw_edge(c):
    st,pts=route(c); sw=float(st.get('strokeWidth',1)); color=col(st.get('strokeColor'),'#000000')
    pts=list(pts); extra=[]
    if st.get('endArrow','classic')!='none':
        ne,poly=arrow(pts[-1],pts[-2],float(st.get('endSize',6)),sw,color); extra.append(poly); full_end=pts[-1]; pts[-1]=ne
    if st.get('startArrow','none')!='none':
        ne,poly=arrow(pts[0],pts[1],float(st.get('startSize',6)),sw,color); extra.append(poly); pts[0]=ne
    d='M'+' L'.join(f'{x:.2f},{y:.2f}' for x,y in pts)
    out.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw:g}" stroke-linejoin="miter" stroke-miterlimit="10"{dash_attr(st,sw)}/>')
    out.extend(extra)
    val=c.get('value') or ''
    if val:
        st2,full=route(c)
        segs=[(full[i],full[i+1]) for i in range(len(full)-1)]
        L=sum(math.hypot(b[0]-a[0],b[1]-a[1]) for a,b in segs); half=L/2
        for a,b in segs:
            l=math.hypot(b[0]-a[0],b[1]-a[1])
            if half<=l:
                f=half/l if l else 0; mx,my=a[0]+(b[0]-a[0])*f,a[1]+(b[1]-a[1])*f; break
            half-=l
        size=float(st.get('fontSize',11)); wtxt=tw(val,size,False)
        bg=col(st.get('labelBackgroundColor'))
        if bg!='none': out.append(f'<rect x="{mx-wtxt/2-2:.2f}" y="{my-size*0.6-1:.2f}" width="{wtxt+4:.2f}" height="{size*1.2+2:.2f}" fill="{bg}"/>')
        out.append(f'<text x="{mx-wtxt/2:.2f}" y="{my+size*0.355:.2f}" font-family="{FAMILY}" font-size="{size:g}" fill="{st.get("fontColor","#000000")}">{esc(val)}</text>')

for c in cells:
    if c.get('vertex')=='1': draw_vertex(c)
    elif c.get('edge')=='1': draw_edge(c)
bg=model.get('background','#ffffff')
svg=f'<svg xmlns="http://www.w3.org/2000/svg" width="{W:g}" height="{H:g}" viewBox="0 0 {W:g} {H:g}"><rect width="{W:g}" height="{H:g}" fill="{bg}"/>'+'\n'.join(out)+'</svg>'
open(OUT_SVG,'w').write(svg)
print('ok',len(out))
if '--debug' in sys.argv:
    for c in cells:
        if c.get('edge')=='1': print(c.get('id'),[(round(x,1),round(y,1)) for x,y in route(c)[1]])
