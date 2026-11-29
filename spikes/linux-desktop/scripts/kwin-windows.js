const active = workspace.activeWindow;
for (const w of workspace.windowList()) {
  if (!w.normalWindow && !w.dialog) continue;
  if (w.resourceClass !== "astra-linux-spike" && w.caption !== "Other app") continue;
  const g = w.frameGeometry;
  print("KWINWIN " + JSON.stringify({ caption: w.caption, app: w.resourceClass, x: g.x, y: g.y, w: g.width, h: g.height, active: w === active, keepAbove: w.keepAbove, skipTaskbar: w.skipTaskbar }));
}
