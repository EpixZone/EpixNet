// Cheerio 1.2's selector adapter still reads isTag from domutils.
// Remove this workspace when addons-linter upgrades to a domutils 4 compatible Cheerio.
export * from "domutils-core";
export { isTag } from "domhandler";
