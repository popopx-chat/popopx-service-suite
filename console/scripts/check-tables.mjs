#!/usr/bin/env node
// Post-build gate for the shipped console file. Mirrors the Python drift
// parsers in gateway/app/main.py so a broken table or a call-site typo fails
// here in seconds instead of in the gateway self-test.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const built = resolve(here, "../../gateway/app/static/index.html");
const source = readFileSync(built, "utf8");

function block(name) {
  const start = source.indexOf(`var ${name} = {`);
  if (start < 0) return "";
  const end = source.indexOf("\n};", start);
  return end < 0 ? "" : source.slice(start, end);
}

function table(name) {
  const out = new Map();
  for (const m of block(name).matchAll(
    /^\s*([A-Za-z]\w*):\s*\["(GET|POST|PUT|PATCH|DELETE)",\s*"(\/[^"]*)"\]/gm,
  )) {
    out.set(m[1], `${m[2]} ${m[3]}`);
  }
  return out;
}

const api = table("API");
const links = table("LINKS");
const called = [...source.matchAll(/\bcall\("([A-Za-z]\w*)"/g)].map((m) => m[1]);
const linked = [...source.matchAll(/\b(?:pageUrl|linkTo)\("([A-Za-z]\w*)"/g)].map((m) => m[1]);
const quoted = new Set([...source.matchAll(/"([A-Za-z]\w*)"/g)].map((m) => m[1]));

const problems = [];
if (api.size === 0) problems.push("var API = { is missing or empty");
for (const key of new Set(called)) {
  if (!api.has(key)) problems.push(`call("${key}") has no API table entry`);
}
for (const key of api.keys()) {
  if (!quoted.has(key)) problems.push(`API entry "${key}" is never cited as a string literal`);
}
for (const key of links.keys()) {
  if (!linked.includes(key)) problems.push(`LINKS entry "${key}" is never opened`);
}

console.log(
  `API ${api.size} entries · LINKS ${links.size} · call keys ${new Set(called).size} · link keys ${new Set(linked).size}`,
);
if (problems.length) {
  for (const line of problems) console.error("FAIL " + line);
  process.exit(1);
}
console.log(`PASS ${built}`);
