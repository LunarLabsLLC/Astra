import json
import sys

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

nodes = []


def walk(node, depth):
    if node is None or depth > 60:
        return
    try:
        nodes.append({"role": node.get_role_name(), "name": node.get_name() or "", "depth": depth})
        for index in range(node.get_child_count()):
            walk(node.get_child_at_index(index), depth + 1)
    except Exception as error:
        nodes.append({"role": "error", "name": str(error), "depth": depth})


desktop = Atspi.get_desktop(0)
for index in range(desktop.get_child_count()):
    app = desktop.get_child_at_index(index)
    if app is not None and sys.argv[1] in (app.get_name() or ""):
        walk(app, 0)
json.dump(nodes, sys.stdout)
