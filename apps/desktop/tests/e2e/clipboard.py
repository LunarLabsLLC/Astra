import json
import sys

import gi

gi.require_version("Gdk", "3.0")
gi.require_version("Gtk", "3.0")
from gi.repository import Gdk, Gtk

clipboard = Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)
found, atoms = clipboard.wait_for_targets()
targets = sorted(atom.name() for atom in atoms) if found else []
hint = None
if "x-kde-passwordManagerHint" in targets:
    data = clipboard.wait_for_contents(Gdk.Atom.intern("x-kde-passwordManagerHint", False))
    hint = data.get_data().decode() if data else None
json.dump({"targets": targets, "text": clipboard.wait_for_text(), "hint": hint}, sys.stdout)
