import assert from "node:assert/strict"
import { readFileSync } from "node:fs"

const module = new WebAssembly.Module(readFileSync(process.argv[2]))
assert.deepEqual(WebAssembly.Module.imports(module), [])
const api = new WebAssembly.Instance(module).exports
api.__wasm_call_ctors?.()
assert.equal(api.bp_version(), 0x00020100)
assert.equal(api.bp_engine_new(0), 0n)

// Exercise ownership in the actual wasm32 runtime, including engine slot reuse.
const first = api.bp_engine_new(1)
const old = api.bp_engine_new(1)
assert.notEqual(first, 0n)
assert.notEqual(old, 0n)
assert.equal(api.bp_engine_free(old), 0)
const second = api.bp_engine_new(1)
assert.notEqual(second, 0n)
assert.notEqual(second, old)
assert.ok(api.bp_engine_free(old) < 0)

const ptr = api.blood_alloc(64, 16) >>> 0
assert.notEqual(ptr, 0)
function open(engine, value) {
  new Uint8Array(api.memory.buffer, ptr, 64).fill(value)
  const handle = api.bp_conn_new(engine, 1, 0, ptr, 64, 1_700_000_000n, 1n)
  assert.notEqual(handle, 0n)
  return handle
}
const a = open(first, 1)
const b = open(second, 2)
assert.ok(api.bp_conn_free(second, a) < 0, "foreign connection accepted")
assert.equal(api.bp_conn_free(second, b), 0)
assert.equal(api.bp_conn_free(first, a), 0)
const replacement = open(first, 3)
assert.ok(api.bp_conn_free(first, a) < 0, "stale connection accepted")
assert.equal(api.bp_conn_free(first, replacement), 0)
new Uint8Array(api.memory.buffer, ptr, 64).fill(0)
api.blood_free(ptr, 64)
assert.equal(api.bp_engine_free(second), 0)
assert.equal(api.bp_engine_free(first), 0)
