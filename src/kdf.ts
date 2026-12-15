/**
 * Generic KDF methods. Common logic for all targets.
 * Doesn't contain WASM-specific/JS-specific code.
 * @module
 */
export { pbkdf2, type KDF, type Pbkdf2Opts } from './_kdf.ts';
