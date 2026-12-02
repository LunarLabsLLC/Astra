import base64
import hashlib
import io
import json
import math
import re
import sys
import tarfile
import unicodedata
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent.parent / "Astra" / "Resources" / "ServiceIcons"
SURFACES = {"light": (0xFF, 0xFF, 0xFF), "dark": (0x10, 0x19, 0x36)}
ALLOWED_LICENCES = {None, "CC0-1.0", "MIT", "Apache-2.0"}
NOTICE_LICENCES = {"MIT", "Apache-2.0"}
MOVE, LINE, QUAD, CUBIC, CLOSE = 0, 1, 2, 3, 4


def fetch_package(version):
    with urllib.request.urlopen(f"https://registry.npmjs.org/simple-icons/{version}") as response:
        meta = json.load(response)
    algorithm, expected = meta["dist"]["integrity"].split("-", 1)
    if algorithm != "sha512":
        sys.exit(f"unexpected integrity algorithm {algorithm}")
    with urllib.request.urlopen(meta["dist"]["tarball"]) as response:
        tarball = response.read()
    if base64.b64encode(hashlib.sha512(tarball).digest()).decode() != expected:
        sys.exit("simple-icons tarball does not match the registry integrity")
    files = {}
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isfile() and (member.name.endswith(".svg") or member.name.endswith(".json")):
                files[member.name.removeprefix("package/")] = archive.extractfile(member).read()
    return files


def normalise(text):
    folded = unicodedata.normalize("NFKD", text)
    stripped = "".join(c for c in folded if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9]", "", stripped.lower())


def luminance(rgb):
    def channel(value):
        value /= 255
        return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4
    r, g, b = (channel(v) for v in rgb)
    return 0.2126 * r + 0.7152 * g + 0.0722 * b


def contrast(a, b):
    high, low = sorted((luminance(a), luminance(b)), reverse=True)
    return (high + 0.05) / (low + 0.05)


def tokens(d):
    for match in re.finditer(r"[MmLlHhVvCcSsQqTtAaZz]|[-+]?(?:\d*\.\d+|\d+\.?)(?:[eE][-+]?\d+)?", d):
        yield match.group(0)


def arc_to_cubics(x1, y1, rx, ry, angle, large, sweep, x2, y2):
    if rx == 0 or ry == 0:
        return [(x1, y1, x2, y2, x2, y2)]
    phi = math.radians(angle)
    cos_phi, sin_phi = math.cos(phi), math.sin(phi)
    dx, dy = (x1 - x2) / 2, (y1 - y2) / 2
    x1p = cos_phi * dx + sin_phi * dy
    y1p = -sin_phi * dx + cos_phi * dy
    rx, ry = abs(rx), abs(ry)
    scale = (x1p ** 2) / (rx ** 2) + (y1p ** 2) / (ry ** 2)
    if scale > 1:
        rx, ry = rx * math.sqrt(scale), ry * math.sqrt(scale)
    numerator = rx ** 2 * ry ** 2 - rx ** 2 * y1p ** 2 - ry ** 2 * x1p ** 2
    denominator = rx ** 2 * y1p ** 2 + ry ** 2 * x1p ** 2
    factor = math.sqrt(max(0, numerator / denominator)) if denominator else 0
    if large == sweep:
        factor = -factor
    cxp, cyp = factor * rx * y1p / ry, -factor * ry * x1p / rx
    cx = cos_phi * cxp - sin_phi * cyp + (x1 + x2) / 2
    cy = sin_phi * cxp + cos_phi * cyp + (y1 + y2) / 2

    def angle_between(ux, uy, vx, vy):
        return math.atan2(ux * vy - uy * vx, ux * vx + uy * vy)

    theta = angle_between(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
    delta = angle_between((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
    if not sweep and delta > 0:
        delta -= 2 * math.pi
    elif sweep and delta < 0:
        delta += 2 * math.pi
    segments = max(1, math.ceil(abs(delta) / (math.pi / 2)))
    step = delta / segments
    alpha = 4 / 3 * math.tan(step / 4)
    curves = []
    for index in range(segments):
        start, end = theta + index * step, theta + (index + 1) * step

        def point(t):
            return (
                cx + rx * math.cos(t) * cos_phi - ry * math.sin(t) * sin_phi,
                cy + rx * math.cos(t) * sin_phi + ry * math.sin(t) * cos_phi,
            )

        def derivative(t):
            return (
                -rx * math.sin(t) * cos_phi - ry * math.cos(t) * sin_phi,
                -rx * math.sin(t) * sin_phi + ry * math.cos(t) * cos_phi,
            )

        p0, p3 = point(start), point(end)
        d0, d3 = derivative(start), derivative(end)
        curves.append((p0[0] + alpha * d0[0], p0[1] + alpha * d0[1], p3[0] - alpha * d3[0], p3[1] - alpha * d3[1], p3[0], p3[1]))
    return curves


def convert(d):
    items = list(tokens(d))
    commands = []
    index = 0
    command = None
    x = y = start_x = start_y = 0.0
    last_control = None
    last_kind = None

    def number():
        nonlocal index
        value = float(items[index])
        index += 1
        return value

    def flag():
        nonlocal index
        token = items[index]
        if len(token) > 1:
            items[index] = token[1:]
            return int(token[0])
        index += 1
        return int(token)

    while index < len(items):
        if re.fullmatch(r"[A-Za-z]", items[index]):
            command = items[index]
            index += 1
        relative = command.islower()
        kind = command.upper()
        ox, oy = (x, y) if relative else (0.0, 0.0)
        if kind == "Z":
            commands.append([CLOSE])
            x, y = start_x, start_y
            last_control, last_kind = None, "Z"
            continue
        if kind == "M":
            x, y = ox + number(), oy + number()
            start_x, start_y = x, y
            commands.append([MOVE, x, y])
            command = "l" if relative else "L"
            last_kind = "M"
            continue
        if kind == "L":
            x, y = ox + number(), oy + number()
            commands.append([LINE, x, y])
        elif kind == "H":
            x = ox + number()
            commands.append([LINE, x, y])
        elif kind == "V":
            y = oy + number()
            commands.append([LINE, x, y])
        elif kind == "C":
            c1x, c1y, c2x, c2y = ox + number(), oy + number(), ox + number(), oy + number()
            x, y = ox + number(), oy + number()
            commands.append([CUBIC, c1x, c1y, c2x, c2y, x, y])
            last_control, last_kind = (c2x, c2y), "C"
            continue
        elif kind == "S":
            c1x, c1y = (2 * x - last_control[0], 2 * y - last_control[1]) if last_kind == "C" else (x, y)
            c2x, c2y = ox + number(), oy + number()
            x, y = ox + number(), oy + number()
            commands.append([CUBIC, c1x, c1y, c2x, c2y, x, y])
            last_control, last_kind = (c2x, c2y), "C"
            continue
        elif kind == "Q":
            qx, qy = ox + number(), oy + number()
            x, y = ox + number(), oy + number()
            commands.append([QUAD, qx, qy, x, y])
            last_control, last_kind = (qx, qy), "Q"
            continue
        elif kind == "T":
            qx, qy = (2 * x - last_control[0], 2 * y - last_control[1]) if last_kind == "Q" else (x, y)
            x, y = ox + number(), oy + number()
            commands.append([QUAD, qx, qy, x, y])
            last_control, last_kind = (qx, qy), "Q"
            continue
        elif kind == "A":
            rx, ry, angle = number(), number(), number()
            large, sweep = flag(), flag()
            end_x, end_y = ox + number(), oy + number()
            for curve in arc_to_cubics(x, y, rx, ry, angle, large, sweep, end_x, end_y):
                commands.append([CUBIC, *curve])
            x, y = end_x, end_y
        else:
            sys.exit(f"unsupported path command {command}")
        last_control, last_kind = None, kind
    flat = []
    for item in commands:
        flat.append(item[0])
        flat.extend(round(value, 3) for value in item[1:])
    return flat


def main():
    version = json.loads((HERE / "package.json").read_text())["devDependencies"]["simple-icons"]
    catalog = json.loads((HERE / "catalog.json").read_text())
    if catalog["simpleIcons"] != version:
        sys.exit(f"catalog.json was checked against {catalog['simpleIcons']}, package.json pins {version}")
    files = fetch_package(version)
    if json.loads(files["package.json"])["version"] != version:
        sys.exit("downloaded package version does not match the pin")
    data = {icon["slug"]: icon for icon in json.loads(files["data/simple-icons.json"])}
    icons, names, domains, notices, dropped = {}, {}, {}, [], {}
    for slug, service in catalog["services"].items():
        icon = data.get(slug)
        if icon is None:
            dropped[slug] = "not in this Simple Icons release"
            continue
        licence = (icon.get("license") or {}).get("type")
        if licence not in ALLOWED_LICENCES:
            dropped[slug] = f"licence {licence}"
            continue
        if icon.get("guidelines") and "guidelines" not in service:
            dropped[slug] = "brand guidelines not reviewed"
            continue
        brand = tuple(int(icon["hex"][i:i + 2], 16) for i in (0, 2, 4))
        colours = {}
        for theme, surface in SURFACES.items():
            passes = contrast(brand, surface) >= 3
            colours[theme] = icon["hex"] if passes and service["colour"] != "mono" else None
        if service["colour"] == "brand" and None in colours.values():
            dropped[slug] = "brand colour required but under 3:1 in a theme"
            continue
        svg = files[f"icons/{slug}.svg"].decode()
        paths = re.findall(r'<path d="([^"]+)"', svg)
        if len(paths) != 1 or 'viewBox="0 0 24 24"' not in svg:
            dropped[slug] = "unexpected SVG structure"
            continue
        icons[slug] = {
            "title": icon["title"],
            "hex": icon["hex"],
            "light": colours["light"],
            "dark": colours["dark"],
            "licence": licence or "none",
            "guidelines": icon.get("guidelines"),
            "path": convert(paths[0]),
        }
        if licence in NOTICE_LICENCES:
            notices.append((icon["title"], licence, icon.get("license", {}).get("url", "")))
        keys = [icon["title"], slug, *icon.get("aliases", {}).get("aka", [])]
        for key in keys:
            names.setdefault(normalise(key), slug)
        for domain in service["domains"]:
            if domain in domains and domains[domain] != slug:
                sys.exit(f"domain {domain} listed twice")
            domains[domain] = slug
    for alias, slug in catalog["aliases"].items():
        if slug in icons:
            if alias != normalise(alias):
                sys.exit(f"alias {alias} is not normalised")
            names[alias] = slug
    OUT.mkdir(parents=True, exist_ok=True)
    manifest = {
        "simpleIcons": version,
        "checked": catalog["checked"],
        "icons": dict(sorted(icons.items())),
        "names": dict(sorted(names.items())),
        "domains": dict(sorted(domains.items())),
        "dropped": dict(sorted(dropped.items())),
    }
    (OUT / "service-icons.json").write_text(json.dumps(manifest, separators=(",", ":"), ensure_ascii=False) + "\n")
    lines = [
        f"Service icons from Simple Icons {version} (https://simpleicons.org), released under CC0 1.0.",
        "Brand names and logos are trademarks of their owners and identify the services your accounts belong to.",
    ]
    for title, licence, url in sorted(notices):
        lines.append(f"{title}: {licence}{' · ' + url if url else ''}")
    (OUT / "ServiceIconsNotice.txt").write_text("\n".join(lines) + "\n")
    print(f"{len(icons)} icons, {len(notices)} with notices, {len(dropped)} dropped")
    for slug, reason in sorted(dropped.items()):
        print(f"  dropped {slug}: {reason}")


main()
