const { copyFileSync } = require("node:fs");
const { join } = require("node:path");
copyFileSync(join(__dirname, "../src/invisiscan/rules.json"), join(__dirname, "out/rules.json"));
