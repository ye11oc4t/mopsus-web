import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = fileURLToPath(new URL("../", import.meta.url));
const lock = JSON.parse(await fs.readFile(path.join(root, "sources.lock.json"), "utf8"));
async function fetchSource(pin, file) {
  if (!/^[a-f0-9]{40}$/.test(pin.commit)) throw new Error("Expected an immutable source revision");
  const url = `https://raw.githubusercontent.com/${pin.repository}/${pin.commit}/${file}`;
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
  return res.text();
}

const [records, registryText, manifest, home] = await Promise.all([
  fetchSource(lock.database, "catalog.json").then(JSON.parse),
  fetchSource(lock.rules, "catalog.json"),
  fs.readFile(path.join(root, "cases/manifest.json"), "utf8").then(JSON.parse),
  fs.readFile(path.join(root, "index.html"), "utf8")
]);
const order = new Map(manifest.map((row, idx) => [row.id, idx]));
records.sort((a, b) => (order.get(a.id) ?? Infinity) - (order.get(b.id) ?? Infinity) || a.id.localeCompare(b.id));
const ids = new Set(records.map(r => r.id));
const rules = {};
for (const [id, item] of Object.entries(JSON.parse(registryText))) {
  if (!item.mopsus_refs.every(ref => ids.has(ref))) throw new Error(`Unknown case in ${id}`);
  const code = await fetchSource(lock.rules, item.path);
  rules[id] = { label: item.label, ref: item.mopsus_refs[0], code: code.trimEnd() };
}
for (const record of records) {
  if (!record.rules.every(id => Object.hasOwn(rules, id))) throw new Error(`Unknown rule in ${record.id}`);
}
const source = home.replaceAll("\r\n", "\n");
const start = source.indexOf("      const RECORDS =");
const end = source.indexOf("      const state =", start);
if (start < 0 || end < 0) throw new Error("Cannot locate catalog in index.html");
const inline = data => JSON.stringify(data, null, 2).replaceAll("<", "\\u003c");
const updated = source.slice(0, start) + `      const RECORDS = ${inline(records)};\n\n      const RULES_LIB = ${inline(rules)};\n\n` + source.slice(end);
if (process.argv.includes("--check")) {
  if (updated !== source) throw new Error("Generated catalog differs from pinned sources");
} else {
  await fs.writeFile(path.join(root, "index.html"), updated);
}
console.log(`Checked ${records.length} incidents and ${Object.keys(rules).length} defensive rules`);
