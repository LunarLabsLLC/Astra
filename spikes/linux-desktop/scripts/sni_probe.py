import sys
import time
from gi.repository import Gio, GLib

pid = int(sys.argv[1])
bus = Gio.bus_get_sync(Gio.BusType.SESSION)


def call(name, path, iface, method, args=None, reply=None):
    return bus.call_sync(name, path, iface, method, args, reply, Gio.DBusCallFlags.NONE, 5000, None).unpack()


def prop(name, path, iface, key):
    return call(name, path, "org.freedesktop.DBus.Properties", "Get", GLib.Variant("(ss)", (iface, key)))[0]


items = prop("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "RegisteredStatusNotifierItems")
mine = []
for entry in items:
    name, _, path = entry.partition("/")
    owner_pid = call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID", GLib.Variant("(s)", (name,)))[0]
    if owner_pid == pid:
        mine.append((name, "/" + path))
print("watcher_total_items", len(items), "astra_items", len(mine))
name, path = mine[0]
print("item", name, path)
props = call(name, path, "org.freedesktop.DBus.Properties", "GetAll", GLib.Variant("(s)", ("org.kde.StatusNotifierItem",)))[0]
for key in ["Id", "Category", "Status", "Title", "IconName", "IconThemePath", "ItemIsMenu", "Menu", "WindowId"]:
    print("prop", key, repr(props.get(key)))
print("prop IconPixmap_count", len(props.get("IconPixmap") or []))
menu = props["Menu"]


def layout():
    root = call(name, menu, "com.canonical.dbusmenu", "GetLayout", GLib.Variant("(iias)", (0, -1, ["label", "visible"])))[1]
    return [(child[0], child[1].get("label"), child[1].get("visible", True)) for child in root[2]]


before = layout()
print("menu_before", before)
lock_id = next(i for i, label, visible in before if label == "Lock" and visible)
call(name, menu, "com.canonical.dbusmenu", "Event", GLib.Variant("(isvu)", (lock_id, "clicked", GLib.Variant("i", 0), 0)))
time.sleep(1.5)
print("menu_after_lock_click", [(i, label) for i, label, visible in layout() if visible])
for method in ["Activate", "SecondaryActivate"]:
    try:
        call(name, path, "org.kde.StatusNotifierItem", method, GLib.Variant("(ii)", (0, 0)))
        print("call", method, "ok")
    except GLib.Error as error:
        print("call", method, "error", error.message)
