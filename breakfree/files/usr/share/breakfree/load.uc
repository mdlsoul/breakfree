// let load = loadfile('/usr/share/breakfree/load.uc')();  load('status').load_config()
// Compiles every module once per process, so that all users of a module also share what it keeps in memory.

'use strict';

const LIB = getenv('BREAKFREE_LIB') || '/usr/share/breakfree';
// These files are also commands, and return their functions only when this variable is set
const LIB_FLAGS = { toml: 'TOML', dns: 'DNS', rollback: 'ROLLBACK', geodata: 'GEO', probe: 'PROBE', diag: 'DIAG', subscribe: 'SUB', rulelist: 'LIST' };

global.breakfree_modules ??= {};

return (name) => {
	if (!global.breakfree_modules[name]) {
		if (LIB_FLAGS[name]) global[`BREAKFREE_${LIB_FLAGS[name]}_LIB`] = true;
		global.breakfree_modules[name] = loadfile(`${LIB}/${name}.uc`)();
	}
	return global.breakfree_modules[name];
};
