import { expect, test } from "bun:test"
import { ptr } from "bun:ffi"
import { BP_ERR_INVALID, BP_NO_DEADLINE, BP_VERSION, loadBloodP2p } from "../src/ffi.ts"

test("connection handles reject foreign engines, recycled engines and reused slots", () => {
  const lib = loadBloodP2p()
  const a = lib.bp_engine_new(1)
  const b = lib.bp_engine_new(1)
  expect(a).not.toBe(0n)
  expect(b).not.toBe(0n)
  expect(lib.bp_engine_free(b)).toBe(0)
  const c = lib.bp_engine_new(1)
  const seed = new Uint8Array(64).fill(1)
  const open = (engine: bigint) => {
    const handle = lib.bp_conn_new(engine, 1, 0, ptr(seed), 64n, 1_700_000_000n, 1n)
    expect(handle).not.toBe(0n)
    return handle
  }
  const reject = (engine: bigint, handle: bigint) => {
    expect(lib.bp_conn_poll_batch(engine, handle, ptr(seed), 64n)).toBe(BP_ERR_INVALID)
    expect(lib.bp_conn_send(engine, handle, 0, ptr(seed), 1n, 1n)).toBe(BP_ERR_INVALID)
    expect(lib.bp_conn_next_deadline_ns(engine, handle)).toBe(BP_NO_DEADLINE)
    expect(lib.bp_conn_free(engine, handle)).toBe(BP_ERR_INVALID)
  }
  try {
    expect(c).not.toBe(0n)
    expect(c).not.toBe(b)
    const x = open(a)
    const y = open(c)
    reject(c, x)
    reject(a, y)
    reject(b, y)
    expect(lib.bp_conn_free(c, y)).toBe(0)
    const z = open(c)
    reject(c, y)
    reject(c, x)
    expect(lib.bp_conn_free(c, z)).toBe(0)
    expect(lib.bp_conn_free(a, x)).toBe(0)
    const retired = new Set<bigint>()
    for (let i = 0; i < 8; i++) {
      const engine = lib.bp_engine_new(1)
      try {
        const current = open(engine)
        for (const stale of retired) reject(engine, stale)
        expect(lib.bp_conn_phase(engine, current)).toBe(0)
        retired.add(current)
      } finally {
        // Destroy the engine with the connection still live.
        expect(lib.bp_engine_free(engine)).toBe(0)
      }
    }
  } finally {
    seed.fill(0)
    lib.bp_engine_free(c)
    lib.bp_engine_free(a)
  }
})

test("native slice traps throw before status, count or handle results escape", () => {
  const lib = loadBloodP2p()
  const buf = new Uint8Array(8).fill(42)
  // The generated ABI wrapper rejects overlapping immutable/mutable slices
  // before entering Blood. Its sentinel 0 would otherwise report admission.
  expect(() => lib.bp_accept_admit(0n, ptr(buf), 8n, 1n, 1n, ptr(buf), 8n)).toThrow(/bp_accept_admit trapped/)
  expect(() => lib.bp_conn_poll_batch(0n, 0n, null, 8n)).toThrow(/bp_conn_poll_batch trapped/)
  expect(() => lib.bp_accept_new(null, 8n)).toThrow(/bp_accept_new trapped/)
  expect(lib.bp_version()).toBe(BP_VERSION)
  expect(lib.bp_engine_free(0n)).toBe(BP_ERR_INVALID)
})
