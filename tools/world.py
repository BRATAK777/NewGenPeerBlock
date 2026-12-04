# Convertit les contours des pays de Natural Earth (GeoJSON 1:110m, domaine public) en Assets/world.txt.
# Usage : python tools/world.py ne_110m_admin_0_countries.geojson src/NewGenPeerBlock.App/Assets/world.txt
# Source : https://github.com/nvkelso/natural-earth-vector (geojson/ne_110m_admin_0_countries.geojson)
import json, sys
src, dst = sys.argv[1], sys.argv[2]
data = json.load(open(src, encoding='utf-8'))
K = 2.0  # 2 px par degré : carte de 720 x 300 (de 84° N à -66° S, sans l'Antarctique)
TOP, BOTTOM = 84.0, -60.0
def pt(lon, lat):
    return f"{(lon + 180) * K:.1f},{(TOP - lat) * K:.1f}"
out = []
for f in data['features']:
    p = f['properties']
    cc = p.get('ISO_A2_EH') or p.get('ISO_A2')
    if not cc or cc == '-99' or cc == 'AQ':
        continue
    g = f['geometry']
    polys = g['coordinates'] if g['type'] == 'MultiPolygon' else [g['coordinates']]
    parts = []
    for poly in polys:
        ring = poly[0]  # contour extérieur seulement (les trous sont invisibles à cette échelle)
        pts = [pt(lon, max(BOTTOM, min(TOP, lat))) for lon, lat in ring]
        # supprimer les points identiques consécutifs une fois arrondis
        dedup = [pts[0]] + [b for a, b in zip(pts, pts[1:]) if a != b]
        if len(dedup) >= 3:
            parts.append("M" + " L".join(dedup) + "Z")
    if parts:
        out.append(f"{cc}|{p.get('NAME_FR') or p.get('NAME')}|{''.join(parts)}")
open(dst, 'w', encoding='utf-8', newline='\n').write(
    "# Contours des pays : Natural Earth 1:110m (domaine public), projection équirectangulaire, 2 px par degré.\n"
    "# Code ISO|nom|chemin WPF. Généré par tools/world.py.\n" + "\n".join(sorted(out)) + "\n")
print(len(out), "pays")
