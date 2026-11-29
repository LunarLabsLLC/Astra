import sys
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

app_filter = sys.argv[1]
press = sys.argv[2] if len(sys.argv) > 2 else None
max_depth = int(sys.argv[3]) if len(sys.argv) > 3 else 40


def walk(node, depth):
    try:
        role = node.get_role_name()
        name = node.get_name() or ""
    except Exception as error:
        print("  " * depth + "error " + str(error))
        return None
    actions = []
    try:
        action = node.get_action_iface()
        if action:
            actions = [action.get_action_name(i) for i in range(action.get_n_actions())]
    except Exception:
        pass
    states = node.get_state_set()
    focusable = states.contains(Atspi.StateType.FOCUSABLE)
    print("  " * depth + f"[{role}] {name!r}" + (f" actions={actions}" if actions else "") + (" focusable" if focusable else ""))
    hit = None
    if press and role in ("push button", "button") and name == press:
        hit = node
    if depth >= max_depth:
        return hit
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            found = walk(child, depth + 1)
            hit = hit or found
    return hit


desktop = Atspi.get_desktop(0)
apps = [desktop.get_child_at_index(i) for i in range(desktop.get_child_count())]
print("registered_apps", [a.get_name() for a in apps if a is not None and app_filter in (a.get_name() or "")])
target = None
for app in apps:
    if app is None or app_filter not in (app.get_name() or ""):
        continue
    target = walk(app, 0) or target
if press:
    if target is None:
        print("press", press, "not found")
    else:
        print("press", press, target.get_action_iface().do_action(0))
