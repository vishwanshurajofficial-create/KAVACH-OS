// Project-local Kilo plugin entry for KAVACH.
// Loads the shared plugin factory without duplicating implementation.
// Format: { id: "kavach", server: pluginFactory }
import createKavachPlugin from '../../src/plugins/kilo/kilo-plugin.js';

export default {
  id: "kavach",
  server: createKavachPlugin,
};
