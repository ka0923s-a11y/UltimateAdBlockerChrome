// Chrome MV3 promise APIs are used directly. Some Chrome versions expose the
// Firefox-style `browser` global as well, but not all; make the shared Safari/
// Chrome runtime code use one stable alias.
globalThis.browser = globalThis.browser || globalThis.chrome;
