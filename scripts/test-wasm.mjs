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
// Matching engine-local slot, generation, seed and time must not repeat ICE
// credentials. Use fresh engines so both local generations start at one.
function credentials() {
  const engine = api.bp_engine_new(1)
  const conn = api.bp_conn_new(engine, 1, 0, ptr, 32, 1_700_000_000n, 1n)
  assert.notEqual(conn, 0n)
  const out = api.blood_alloc(4096, 16) >>> 0
  assert.notEqual(out, 0)
  const n = api.bp_conn_create_offer(engine, conn, 2n, out, 4096)
  assert.ok(n > 0 && n <= 4096)
  const sdp = new TextDecoder().decode(new Uint8Array(api.memory.buffer, out, n))
  api.blood_free(out, 4096)
  assert.equal(api.bp_engine_free(engine), 0)
  return ["ufrag", "pwd"].map(field => {
    const match = sdp.match(new RegExp(`^a=ice-${field}:(\\S+)`, "m"))
    assert.ok(match)
    return match[1]
  })
}
const before = credentials()
const after = credentials()
assert.notEqual(before[0], after[0])
assert.notEqual(before[1], after[1])
new Uint8Array(api.memory.buffer, ptr, 64).fill(0)
api.blood_free(ptr, 64)
assert.equal(api.bp_engine_free(second), 0)
assert.equal(api.bp_engine_free(first), 0)
