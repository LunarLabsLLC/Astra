const platforms = {
  ios: { label: "iPhone", frame: "devices/iphone.webp", size: [1350, 2760], screen: [72, 69, 1206, 2622, 180] },
  android: { label: "Android", frame: "devices/galaxy.svg", size: [1166, 2474], screen: [43, 37, 1080, 2400, 110] },
};

const frames = [
  {
    id: "codes",
    label: "Your codes",
    title: "Your identity.<br><em>Without boundaries.</em>",
    text: {
      ios: "Every sign-in code in one vault on your iPhone. No account needed.",
      android: "Every sign-in code in one vault on your phone. No account needed.",
    },
    alt: "The Codes list with GitHub, GitLab, Hetzner and other accounts, each with its code and countdown",
  },
  {
    id: "add",
    label: "Add an account",
    title: "Scan it, type it<br><em>or paste it.</em>",
    text: {
      ios: "Add an account from a QR code, a setup key or a setup link.",
      android: "Add an account from a QR code, a setup key or a setup link.",
    },
    alt: "The Add an account options: scan a QR code, enter a setup key, paste a setup link or import from another app",
  },
  {
    id: "import",
    label: "Import",
    title: "Bring your codes<br><em>with you.</em>",
    text: {
      ios: "Import from Bitwarden, Proton Authenticator or Proton Pass, straight into your vault.",
      android: "Import from Bitwarden, Proton Authenticator or Proton Pass. Nothing is added until you review it.",
    },
    alt: "Accounts being imported from an export file",
  },
  {
    id: "detail",
    label: "Account details",
    title: "One tap,<br><em>one code.</em>",
    text: {
      ios: "Open an account for its code and details. Edit it, move it or send it to Trash.",
      android: "Open an account for its code and details. Edit it or send it to Trash.",
    },
    alt: "The GitHub account with its current code, code type and vault",
  },
  {
    id: "locked",
    label: "Unlock",
    title: "Opens for you,<br><em>and only you.</em>",
    text: {
      ios: "Face ID or your master password opens it. Astra locks again when you leave it.",
      android: "Unlock with your fingerprint, face or screen lock, or your Recovery Key.",
    },
    alt: "Astra's unlock and lock settings",
  },
  {
    id: "sync",
    label: "Sync",
    title: "Sync that stays<br><em>encrypted.</em>",
    text: {
      ios: "The server stores only encrypted data it can't read. Revoke any device from the list.",
      android: "The server stores only encrypted data it can't read. Turn it on with a server address.",
    },
    alt: "The sync screen",
  },
];

function phone(id, shot, alt) {
  const p = platforms[id];
  const [left, top, width, height, radius] = p.screen;
  const [w, h] = p.size;
  const figure = document.createElement("figure");
  figure.className = "phone";
  figure.innerHTML = `<img class="screen" src="screens/${id}/${shot}.png" alt=""><img src="${p.frame}" alt="" aria-hidden="true">`;
  figure.setAttribute("role", "img");
  figure.setAttribute("aria-label", `${p.label}: ${alt}`);
  Object.assign(figure.firstElementChild.style, {
    left: `${(left / w) * 100}%`,
    top: `${(top / h) * 100}%`,
    width: `${(width / w) * 100}%`,
    height: `${(height / h) * 100}%`,
    borderRadius: `${(radius / width) * 100}% / ${(radius / height) * 100}%`,
  });
  return figure;
}
