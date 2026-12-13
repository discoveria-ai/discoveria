// Compare canon/1 (math-receipts/scripts/validate_receipt.mjs) against Python JCS output.
import { readFileSync } from "node:fs";
import { pathToFileURL, fileURLToPath } from "node:url";

const validatorPath =
  process.argv[3] ||
  process.env.MATH_RECEIPTS_VALIDATOR ||
  fileURLToPath(new URL("../../math-receipts/scripts/validate_receipt.mjs", import.meta.url));

const mod = await import(pathToFileURL(validatorPath).href);
const rows = JSON.parse(readFileSync(process.argv[2], "utf8"));
let bad = 0;
for (const [json, jcs] of rows) {
  const out = mod.canonicalizeCanon1(JSON.parse(json));
  if (out !== jcs) {
    bad++;
    console.log("DIFF", out.slice(0, 120), "|", jcs.slice(0, 120));
  }
}
console.log(bad === 0 ? "ALL_EQUAL " + rows.length : "DIFFS " + bad);
process.exit(bad ? 1 : 0);
