import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "..");
const manifest = JSON.parse(fs.readFileSync(path.join(root, "cases", "manifest.json"), "utf8"));
const errors = [];
const titles = new Set();

const home = fs.readFileSync(path.join(root, "index.html"), "utf8").replaceAll("\r\n", "\n");
const catalog = JSON.parse(home.split("const RECORDS = ")[1].split(";\n\n      const RULES_LIB")[0]);
const manifestIds = new Set(manifest.map(entry => entry.id));
if (manifest.length !== catalog.length || catalog.some(record => !manifestIds.has(record.id))) {
  errors.push("Case pages differ from the published catalog");
}

const archive = fs.readFileSync(path.join(root, "impact", "archive", "index.html"), "utf8").replaceAll("\r\n", "\n");
const mapRecords = JSON.parse(archive.match(/const INCIDENTS = (\[[\s\S]*?\n\]);/)[1]);
const mapPaths = new Map(mapRecords.map(record => [record.id, record.path]));
if (mapRecords.length !== manifest.length || mapPaths.size !== manifest.length ||
    manifest.some(entry => mapPaths.get(entry.id) !== `/cases/${entry.path}`)) {
  errors.push("Archive impact map differs from the published case pages");
}

for (const entry of manifest) {
  const file = path.join(root, "cases", entry.path, "index.html");
  if (!fs.existsSync(file)) {
    errors.push(`Missing ${entry.path}`);
    continue;
  }
  const source = fs.readFileSync(file, "utf8");
  const checks = [
    [source.includes(`<span>${entry.id}</span>`), "record ID"],
    [source.includes("What defenders need to know"), "executive briefing"],
    [source.includes("How the risk develops"), "attack/failure path"],
    [source.includes("What happened, and when"), "timeline"],
    [source.includes("The evidence for AI’s role"), "AI-attribution evidence"],
    [source.includes("Evidence and confidence matrix"), "confidence matrix"],
    [source.includes("What to verify in your environment"), "defender analysis"],
    [source.includes("Defensive coverage"), "defensive coverage"],
    [source.includes("Known gaps and limits"), "limitations"],
    [source.includes("Provenance"), "sources"],
    [!source.includes("undefined"), "no undefined values"]
  ];
  for (const [passed, label] of checks) if (!passed) errors.push(`${entry.id}: failed ${label}`);
  if (titles.has(entry.title)) errors.push(`Duplicate title: ${entry.title}`);
  titles.add(entry.title);
}


if (!home.includes("static-case-routing")) errors.push("Home page is missing static case routing");

if (errors.length) {
  console.error(errors.join("\n"));
  process.exit(1);
}

console.log(`Validated ${manifest.length} case pages, ${titles.size} unique titles, and home-page routing.`);
