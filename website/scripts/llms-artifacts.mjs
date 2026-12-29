// Plain-Markdown copies of the docs for agents that fetch over HTTP, built from
// docs/content/docs/*.mdx in meta.json order.
//
//   node scripts/llms-artifacts.mjs          write public/docs/<slug>.md and public/llms-full.txt
//                                            (both gitignored, run after the docs export is copied)
//   node scripts/llms-artifacts.mjs --write  regenerate the "## Docs" section of public/llms.txt
//   node scripts/llms-artifacts.mjs --check  exit 1 if that section is stale
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
export const BASE_URL = "https://www.getsockguard.com";
export const docsDir = join(here, "..", "..", "docs", "content", "docs");
export const publicDir = join(here, "..", "public");
export const indexFile = join(publicDir, "llms.txt");
// Files the docs app serves under /docs, so a link to one isn't a missing page.
const docsPublicDir = join(here, "..", "..", "docs", "public");

const readSlugs = (dir = docsDir) => JSON.parse(readFileSync(join(dir, "meta.json"), "utf8")).pages;
const SLUGS = new Set(readSlugs());

const CALLOUT_LABELS = { info: "Note", warn: "Warning", warning: "Warning", error: "Error" };
const FENCE_OPEN = /^[ \t>]*(`{3,}(?=[^`]*$)|~{3,})/;
const FENCE_CLOSE = /^( *)(`{3,}|~{3,})[ \t]*$/;
const QUOTE_PREFIX = /^(?:[ \t]*> ?)*/;
// A code span may wrap across lines but never across a blank line.
const CODE_SPAN = /(?<![\\`])(`+)(?!`)(?:(?!\n[ \t]*\n)[\s\S])*?(?<!`)\1(?!`)/g;

const pageUrl = (slug) => (slug === "index" ? `${BASE_URL}/docs` : `${BASE_URL}/docs/${slug}`);
const markdownUrl = (slug) => `${BASE_URL}/docs/${slug}.md`;

function splitQuote(line) {
  const prefix = QUOTE_PREFIX.exec(line)[0];
  return { depth: prefix.split(">").length - 1, rest: line.slice(prefix.length) };
}

// Swaps fenced blocks and code spans for placeholders so no rewrite can touch them.
function maskCode(body, file) {
  const fences = [];
  const spans = [];
  const lines = [];
  let fence = null;

  for (const line of body.split("\n")) {
    if (fence) {
      const { depth, rest } = splitQuote(line);
      // Leaving the blockquote would end the fence early.
      if (depth < fence.depth) break;
      fence.lines.push(line);
      const close = depth === fence.depth ? FENCE_CLOSE.exec(rest) : null;
      if (
        close &&
        close[1].length <= fence.maxIndent &&
        close[2][0] === fence.marker[0] &&
        close[2].length >= fence.marker.length
      ) {
        lines.push(`\0F${fences.push(fence.lines) - 1}\0`);
        fence = null;
      }
      continue;
    }
    const open = FENCE_OPEN.exec(line);
    if (!open) {
      lines.push(line);
      continue;
    }
    const { depth, rest } = splitQuote(line);
    // Three spaces past the container. A list-indented opener is its own floor.
    const maxIndent = Math.max(3, rest.length - rest.trimStart().length);
    fence = { marker: open[1], lines: [line], depth, maxIndent };
  }
  if (fence) throw new Error(`${file}: unclosed code fence`);

  const text = lines.join("\n").replace(CODE_SPAN, (span) => `\0C${spans.push(span) - 1}\0`);
  const restore = (masked) =>
    masked
      .replace(/^(.*?)\0F(\d+)\0/gm, (_match, prefix, i) =>
        fences[i].map((line) => `${prefix}${line}`).join("\n"),
      )
      .replace(/\0C(\d+)\0/g, (_match, i) => spans[i]);
  return { text, restore };
}

// Site-relative docs links resolve under /docs, the way Next's basePath serves them.
function resolveLink(target, slug) {
  if (/^[a-z][a-z0-9+.-]*:/i.test(target)) return target;
  if (target.startsWith("#")) return `${pageUrl(slug)}${target}`;
  if (/^\/docs(?=$|[/#?])/.test(target)) return `${BASE_URL}${target}`;
  if (target.startsWith("/")) return `${BASE_URL}/docs${target}`;
  return new URL(target, `${BASE_URL}/docs/`).href;
}

// The HTML pages answer 429 to plain fetchers, so links to a docs page go to its
// Markdown copy. Anything else keeps its address.
function markdownLink(target, slug, file) {
  const resolved = resolveLink(target, slug);
  const url = URL.parse(resolved);
  const docsPath = /^(?:www\.)?getsockguard\.com$/.test(url?.hostname ?? "")
    ? /^\/docs(?:\/(.*?))?\/*$/.exec(url.pathname)
    : null;
  if (!docsPath) return resolved;

  const page = (docsPath[1] || "index").replace(/\.md$/, "");
  if (SLUGS.has(page)) return `${markdownUrl(page)}${url.search}${url.hash}`;

  const asset = join(docsPublicDir, page);
  const isAsset = existsSync(asset) && statSync(asset).isFile();
  if (!isAsset) {
    throw new Error(`${file}: link to a docs page that doesn't exist: ${target}`);
  }
  return resolved;
}

// Only quoted strings can be read; an expression or any other attribute fails.
function calloutAttributes(attributes, file) {
  const found = {};
  const rest = attributes.replace(
    /(?<=^|\s)(type|title)=(?:"([^"]*)"|'([^']*)')(?=\s|$)/g,
    (_match, name, double, single) => {
      found[name] = double ?? single;
      return "";
    },
  );
  if (rest.trim()) throw new Error(`${file}: unsupported Callout attribute: ${rest.trim()}`);
  return found;
}

function blockquote({ type = "info", title }, content) {
  const label = CALLOUT_LABELS[type] ?? type;
  const lines = content.replace(/^\n+|\s+$/g, "").split("\n");
  // Fence placeholders carry their indent inside the fence, so they don't count.
  const indent = Math.min(
    ...lines
      .filter((line) => line.trim() && !line.startsWith("\0F"))
      .map((line) => line.length - line.trimStart().length),
  );
  const dedent = (line) => (line.startsWith("\0F") ? line : line.slice(indent));
  return [`**${label}${title ? `: ${title}` : ""}**`, "", ...lines.map(dedent)]
    .map((line) => (line.trim() ? `> ${line}` : ">"))
    .join("\n");
}

export function mdxToMarkdown(body, slug, file = `${slug}.mdx`) {
  const { text, restore } = maskCode(body.replace(/\r\n/g, "\n"), file);
  // The copies can't carry these: custom ids would break fragments, and
  // reference definitions would skip the link rewrite.
  const customId = /^[ \t>]*#{1,6} .*\[#[^\]\n]*\][ \t#]*$/m.exec(text);
  if (customId) throw new Error(`${file}: custom heading id: ${customId[0].trim()}`);
  const definition = /^[ \t>]*(?:(?:[-*+]|\d+[.)]) +)?\[[^\]\n]+\]:.*$/m.exec(text);
  if (definition) throw new Error(`${file}: reference-style link: ${definition[0].trim()}`);
  const markdown = text
    .replace(/\{\/\*[\s\S]*?\*\/\}/g, "")
    .replace(/^import\s+(?:[^\n]*?\sfrom\s+)?["'][^"'\n]+["'];?[ \t]*$/gm, "")
    .replace(/<Callout\b([^>]*)>([\s\S]*?)<\/Callout>/g, (_match, attributes, content) =>
      blockquote(calloutAttributes(attributes, file), content),
    )
    // The configuration page's guide index is raw HTML.
    .replace(/<a\b[^>]*?\shref="([^"]*)"[^>]*>([\s\S]*?)<\/a>/g, "[$2]($1)")
    .replace(/<summary>([\s\S]*?)<\/summary>/g, "**$1**")
    .replace(/^<\/?details\b[^>]*>[ \t]*$/gm, "")
    .replace(
      /\]\(([^()\s]+)((?:\s+"[^"\n]*")?)\)/g,
      (_match, target, title) => `](${markdownLink(target, slug, file)}${title})`,
    )
    .replace(/\n{3,}/g, "\n\n");

  const leak = /(?<!\\)(?:<(?![a-z][a-z0-9+.-]*:)[A-Za-z/!>][^\n>]*>?|\{[^\n}]*\}?)/i.exec(
    markdown,
  );
  if (leak) throw new Error(`${file}: unsupported JSX or expression: ${leak[0]}`);
  return restore(markdown).trim();
}

export function parsePage(source, slug) {
  const file = `docs/content/docs/${slug}.mdx`;
  const front = /^---\r?\n([\s\S]*?)\r?\n---\r?\n/.exec(source);
  const field = (name) =>
    new RegExp(`^${name}:[ \\t]*(.+)$`, "m")
      .exec(front?.[1] ?? "")?.[1]
      .trim()
      .replace(/^(["'])(.*)\1$/, "$2");
  const title = field("title");
  const description = field("description");
  if (!title || !description) throw new Error(`${file} needs a title and a description`);
  return {
    slug,
    title,
    description,
    body: mdxToMarkdown(source.slice(front[0].length), slug, file),
  };
}

export function readPages(dir = docsDir) {
  const pages = readSlugs(dir);
  const unlisted = readdirSync(dir).filter(
    (name) => name.endsWith(".mdx") && !pages.includes(name.slice(0, -4)),
  );
  if (unlisted.length) throw new Error(`not listed in meta.json: ${unlisted.join(", ")}`);
  return pages.map((slug) => parsePage(readFileSync(join(dir, `${slug}.mdx`), "utf8"), slug));
}

export const renderPage = ({ title, description, body }) =>
  `# ${title}\n\n${description}\n\n${body}\n`;

export function renderFull(pages) {
  return pages
    .map(
      ({ slug, title, description, body }) =>
        `# ${title}\n\nSource: ${pageUrl(slug)}\n\n${description}\n\n${body}\n`,
    )
    .join("\n---\n\n");
}

export function renderIndex(current, pages, schemas) {
  const section = [
    "## Docs",
    "",
    "Every docs page as plain Markdown:",
    "",
    ...pages.map((p) => `- [${p.title}](${markdownUrl(p.slug)}): ${p.description}`),
    "",
    `All pages in one file: ${BASE_URL}/llms-full.txt`,
    "",
    "JSON Schemas:",
    "",
    ...schemas.map((name) => `- [${name}](${BASE_URL}/schema/${name})`),
    "",
    "",
  ].join("\n");
  const existing = /^## Docs\n[\s\S]*?(?=^## |(?![\s\S]))/m;
  if (existing.test(current)) return current.replace(existing, () => section);
  return current.replace(/^## License$/m, () => `${section}## License`);
}

export const readSchemas = () =>
  readdirSync(join(publicDir, "schema"))
    .filter((name) => name.endsWith(".json"))
    .sort();

export function writeArtifacts(outDir = publicDir, pages = readPages()) {
  mkdirSync(join(outDir, "docs"), { recursive: true });
  for (const page of pages) {
    writeFileSync(join(outDir, "docs", `${page.slug}.md`), renderPage(page));
  }
  writeFileSync(join(outDir, "llms-full.txt"), renderFull(pages));
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const mode = process.argv[2];
  if (mode === "--write" || mode === "--check") {
    const current = readFileSync(indexFile, "utf8");
    const next = renderIndex(current, readPages(), readSchemas());
    if (mode === "--write") {
      writeFileSync(indexFile, next);
    } else if (current !== next) {
      console.error("public/llms.txt is stale. Run: node scripts/llms-artifacts.mjs --write");
      process.exit(1);
    }
  } else {
    writeArtifacts();
  }
}
