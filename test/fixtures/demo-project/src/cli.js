#!/usr/bin/env node
// Command line entry point. Uses minimist 1.2.5 (vulnerable: GHSA-xvch-5gv4-984h).
//   node src/cli.js --template "Hello <%= name %>" --name Ada
const minimist = require('minimist');
const { renderEmail } = require('./email');

function parseArgs(argv) {
  return minimist(argv, { string: ['template', 'name'] });
}

function main(argv = process.argv.slice(2)) {
  const args = parseArgs(argv);
  const output = renderEmail(args.template || 'Hello <%= name %>', { name: args.name || 'there' });
  process.stdout.write(output + '\n');
}

if (require.main === module) main();

module.exports = { parseArgs, main };
