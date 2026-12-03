#!/usr/bin/env node
// Installed entry point. The generated ~/.local/bin/kavach shim execs this file
// through the `current` symlink, so the same bytes serve every installed version.
import { main, EXIT } from '../src/cli/kavach-cli.mjs';

main().then((code) => { process.exitCode = code; }).catch((err) => {
  console.error(`kavach: ${err && err.message ? err.message : err}`);
  process.exitCode = EXIT.ERROR;
});
