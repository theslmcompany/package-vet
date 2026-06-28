// Copies bundled data files tsc doesn't emit (JSON) into dist so the build is
// self-contained. Run as a build step after tsc.
import fs from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const from = path.join(root, "src", "ecosystems", "npm", "data");
const to = path.join(root, "dist", "ecosystems", "npm", "data");

await fs.mkdir(to, { recursive: true });
for (const file of await fs.readdir(from)) {
  await fs.copyFile(path.join(from, file), path.join(to, file));
}
console.log(`Copied data files to ${to}`);
