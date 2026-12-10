// Prints the bundled, minified and gzipped size of each entry point, as a browser or React Native
// bundler would ship it. The README's size table comes from this.
import { build } from "esbuild";
import { gzipSync } from "node:zlib";
for (const [name, entry] of [["@fascia/passport-core", "src/index.js"], ["@fascia/passport-core/envelope", "src/envelope.js"]]) {
  const out = await build({ entryPoints: [entry], bundle: true, format: "esm", platform: "browser", minify: true, legalComments: "none", write: false });
  const bytes = out.outputFiles[0].contents;
  console.log(`${name}: ${bytes.length} bytes minified, ${gzipSync(bytes, { level: 9 }).length} gzipped`);
}
