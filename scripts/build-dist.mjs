import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const dist = path.join(root, "dist");

if (path.dirname(dist) !== root || path.basename(dist) !== "dist") {
  throw new Error(`Refusing to replace unexpected output directory: ${dist}`);
}

fs.rmSync(dist, { recursive: true, force: true });
fs.mkdirSync(dist, { recursive: true });

fs.copyFileSync(path.join(root, "index.html"), path.join(dist, "index.html"));
fs.copyFileSync(path.join(root, "brand.css"), path.join(dist, "brand.css"));
fs.copyFileSync(path.join(root, "i18n.js"), path.join(dist, "i18n.js"));
fs.cpSync(path.join(root, "cases"), path.join(dist, "cases"), { recursive: true });
fs.cpSync(path.join(root, "impact"), path.join(dist, "impact"), { recursive: true });

const headers = `/*
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
  Permissions-Policy: camera=(), microphone=(), geolocation=()

/*.html
  Cache-Control: public, max-age=300

/cases/*
  Cache-Control: public, max-age=300
`;

fs.writeFileSync(path.join(dist, "_headers"), headers);
console.log("Built Cloudflare static assets in dist/.");
