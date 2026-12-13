import { h, replace, svg } from "./dom.js";

const calm = matchMedia("(prefers-reduced-motion: reduce)");
const soft = "cubic-bezier(.2,.78,.18,1)";
const firm = "cubic-bezier(.24,1.36,.42,1)";
const star = svg("svg", { class: "polaris", viewBox: "0 0 100 100", "aria-hidden": "true" });
const ink = svg("linearGradient", { id: "starlight", x1: ".35", y1: "0", x2: ".65", y2: "1" });
for (const [offset, color] of [[0, "#7CDDF6"], [.32, "#308DF1"], [.63, "#1D51CE"], [1, "#0B237A"]]) {
  ink.append(svg("stop", { offset, "stop-color": color }));
}
const [body, point] = [...document.querySelectorAll("#m-star path")].map((path) => path.cloneNode());
star.append(ink, body, point);

const folds = ["dawn", "dusk"].map((side) => {
  const layer = h("div", { class: side, "aria-hidden": "true" });
  for (const color of ["#A8E8FC", "#5EC2FA", "#308DF1", "#2055CE", "#102F8C"]) {
    const wave = svg("svg", { viewBox: "0 0 720 480", preserveAspectRatio: "none" });
    wave.append(svg("path", { fill: color, d: "M0 0H720C492 230 154 66 0 480Z" }));
    layer.append(wave);
  }
  return layer;
});
let arrived = false;

function move(node, transform, duration, easing, delay = 0) {
  const from = getComputedStyle(node).transform;
  node.getAnimations().forEach((animation) => animation.cancel());
  node.style.transform = transform;
  if (duration && !calm.matches) node.animate([{ transform: from }, { transform }], { duration, delay, easing, fill: "backwards" });
}

export function settle(strength) {
  const lift = { weak: 9, fair: 6, strong: 3, veryStrong: 0 }[strength] ?? 12;
  const transform = `translateY(${-lift}px)`;
  if (point.style.transform !== transform) move(point, transform, 300, firm);
}

export function progress(step) {
  return h("span", { class: "steps", role: "img", "aria-label": `Step ${step} of 2` },
    [1, 2].map((n) => h("i", { class: step === n ? "current" : "" })));
}

export function present(root, ...children) {
  const prev = star.isConnected ? star.getBoundingClientRect() : null;
  const opening = root.querySelector(".stage");
  const daily = opening?.classList.contains("unlock");
  const entering = children[0].querySelector(".stage");
  const welcome = entering?.classList.contains("welcome");
  const password = entering?.classList.contains("password");
  const first = welcome && !arrived;
  const oldTitle = opening?.querySelector(".col > h1");
  const oldBox = oldTitle?.getBoundingClientRect();
  replace(root, children);
  const slot = root.querySelector(".dock");
  if (!slot) return;
  slot.append(star);
  star.getAnimations().forEach((animation) => animation.cancel());
  star.removeAttribute("style");
  const box = slot.getBoundingClientRect();
  const falling = prev && box.top > prev.top + 12;
  if (entering) {
    entering.prepend(...folds);
    for (const layer of folds) {
      [...layer.children].forEach((wave, i) => {
        const offset = welcome ? 0 : password ? -24 - i * 2 : entering.classList.contains("unlock") ? -12 : -105;
        if (first) wave.style.transform = "translate(-45%, -45%)";
        move(wave, `translate(${offset}%, ${offset}%)`, first ? 520 : 410, soft, i * 20);
      });
    }
  }
  if (first) {
    arrived = true;
    if (!calm.matches) {
      body.animate([{ transform: "translate(20px,28px) rotate(14deg) scale(.7)" }, { transform: "none" }], { duration: 540, easing: firm });
      point.style.transform = "translate(-16px,-36px) rotate(-16deg)";
    }
  }
  move(point, password ? "translateY(-12px)" : "none", first ? 560 : 300, firm, first ? 48 : 0);
  if (prev && box.width && (opening || entering) && !calm.matches) {
    const transform = `translate(${prev.left - box.left}px,${prev.top - box.top}px) scale(${prev.width / box.width})`;
    if (!entering) {
      Object.assign(star.style, { position: "fixed", left: box.left + "px", top: box.top + "px", width: box.width + "px", height: box.height + "px" });
    }
    const flight = star.animate([{ transform }, { transform: "none" }], {
      duration: daily || falling ? 360 : 480, delay: falling ? 112 : 0, easing: entering ? soft : "cubic-bezier(.32,0,.14,1)", fill: "backwards",
    });
    flight.onfinish = () => star.removeAttribute("style");
  }
  if (oldTitle) {
    const echo = h("div", { class: oldTitle.className, "aria-hidden": "true", inert: true, text: oldTitle.textContent });
    Object.assign(echo.style, { position: "fixed", textAlign: "center", top: oldBox.top + "px", left: oldBox.left + "px", width: oldBox.width + "px" });
    root.append(echo);
    echo.animate([{ opacity: 1 }, { opacity: 0 }], { duration: calm.matches ? 80 : entering ? 116 : 156, fill: "forwards" }).onfinish = () => echo.remove();
  }
  if (!entering && !opening) return;
  const groups = entering ? root.querySelectorAll(".col > :not(.dock)") : root.querySelectorAll(".side > :not(.brand), .brand > :not(.dock), .lpane, .dpane");
  groups.forEach((node, index) => {
    const crossing = prev && prev.top > box.bottom && node.tagName === "H1";
    let delay = (first ? 112 : daily ? 48 : 96) + Math.min(5, index) * (daily ? 12 : 24);
    if (crossing) delay = 180;
    if (!entering) delay = node.closest(".brand") ? 304 : node.closest(".side") ? 216 : 96;
    if (daily) delay = Math.min(delay, 172);
    if (calm.matches) delay = 0;
    node.animate([{ opacity: 0, transform: calm.matches ? "none" : "translateY(12px)" }, { opacity: 1, transform: "none" }],
      { duration: calm.matches ? 100 : daily ? 260 : 320, delay, easing: soft, fill: "backwards" });
  });
}
