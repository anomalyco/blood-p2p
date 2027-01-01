#!/usr/bin/env bun
// Stages and packs @anomaly/p2p and its per-platform native binary packages.
//
// Usage:
//   bun scripts/package-npm.ts --list
//   bun scripts/package-npm.ts --version <semver> --artifacts <dir> --out <dir> [--platforms a,b] [--dry-run]
//
// Expects <artifacts>/<platform>/<lib> and <artifacts>/<platform>/blood_p2p.h for each
// selected platform, and a built sdk/ts/dist/ directory.

import { execFileSync } from "node:child_process"
import {
  chmodSync,
  copyFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs"
import { join, resolve } from "node:path"
import { fileURLToPath } from "node:url"

export interface PlatformSpec {
  id: string
  name: string
  os: "linux" | "darwin" | "win32"
  cpu: "x64" | "arm64"
  libc?: "glibc"
  lib: string
}

export const MAIN_PACKAGE = "@anomaly/p2p"

export const PLATFORMS: readonly PlatformSpec[] = [
  { id: "linux-x64", name: "@anomaly/p2p-linux-x64", os: "linux", cpu: "x64", libc: "glibc", lib: "libblood_p2p.so" },
  { id: "linux-arm64", name: "@anomaly/p2p-linux-arm64", os: "linux", cpu: "arm64", libc: "glibc", lib: "libblood_p2p.so" },
  { id: "darwin-arm64", name: "@anomaly/p2p-darwin-arm64", os: "darwin", cpu: "arm64", lib: "libblood_p2p.dylib" },
  { id: "darwin-x64", name: "@anomaly/p2p-darwin-x64", os: "darwin", cpu: "x64", lib: "libblood_p2p.dylib" },
  { id: "win32-x64", name: "@anomaly/p2p-win32-x64", os: "win32", cpu: "x64", lib: "blood_p2p.dll" },
]

const REPOSITORY = {
  type: "git",
  url: "git+https://github.com/anomalyco/blood-p2p.git",
}

const ENTRYPOINTS = ["index", "signal", "bun", "ffi", "pair", "pair-token", "stun", "browser", "testing"] as const
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/

function usage(): never {
  console.error(
    "usage: bun scripts/package-npm.ts --list | --version <semver> --artifacts <dir> --out <dir> [--platforms a,b] [--dry-run]",
  )
  process.exit(1)
}

function parseArgs(argv: string[]) {
  let version = ""
  let artifacts = ""
  let out = ""
  let platformsArg = ""
  let dryRun = false
  let list = false

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === "--list") list = true
    else if (arg === "--dry-run") dryRun = true
    else if (arg === "--version") version = argv[++i] ?? ""
    else if (arg === "--artifacts") artifacts = argv[++i] ?? ""
    else if (arg === "--out") out = argv[++i] ?? ""
    else if (arg === "--platforms") platformsArg = argv[++i] ?? ""
    else usage()
  }

  return { version, artifacts, out, platformsArg, dryRun, list }
}

function assertNonEmptyFile(path: string, label: string): void {
  if (!existsSync(path)) throw new Error(`missing ${label}: ${path}`)
  const st = statSync(path)
  if (!st.isFile() || st.size === 0) throw new Error(`empty or non-file ${label}: ${path}`)
}

function assertBinaryFormat(path: string, spec: PlatformSpec): void {
  const data = readFileSync(path)
  if (spec.os === "linux") {
    const isElf = data.length >= 20 && data[0] === 0x7f && data[1] === 0x45 && data[2] === 0x4c && data[3] === 0x46
    const wantMachine = spec.cpu === "x64" ? 62 : 183
    if (!isElf || data.readUInt16LE(18) !== wantMachine) {
      throw new Error(`unexpected ELF binary for ${spec.id}: ${path}`)
    }
    return
  }
  if (spec.os === "darwin") {
    const isMachO64 = data.length >= 8 && data.readUInt32LE(0) === 0xfeedfacf
    const wantCpu = spec.cpu === "arm64" ? 0x0100000c : 0x01000007
    if (!isMachO64 || data.readUInt32LE(4) !== wantCpu) {
      throw new Error(`unexpected Mach-O binary for ${spec.id}: ${path}`)
    }
    return
  }
  // win32 PE/COFF (x64 = 0x8664)
  if (data.length < 0x40 || data[0] !== 0x4d || data[1] !== 0x5a) {
    throw new Error(`unexpected PE binary (missing MZ) for ${spec.id}: ${path}`)
  }
  const peOff = data.readUInt32LE(0x3c)
  const isPe =
    peOff + 6 <= data.length &&
    data[peOff] === 0x50 &&
    data[peOff + 1] === 0x45 &&
    data[peOff + 2] === 0 &&
    data[peOff + 3] === 0
  if (!isPe || data.readUInt16LE(peOff + 4) !== 0x8664) {
    throw new Error(`unexpected PE binary for ${spec.id}: ${path}`)
  }
}

function writeJson(path: string, value: unknown): void {
  writeFileSync(path, JSON.stringify(value, null, 2) + "\n")
}

function packDir(dir: string, outDir: string, dryRun: boolean): void {
  const args = dryRun
    ? ["pack", "--dry-run", "--ignore-scripts"]
    : ["pack", "--quiet", "--ignore-scripts", "--pack-destination", outDir]
  execFileSync("npm", args, { cwd: dir, stdio: "inherit" })
}

function main(): void {
  const opts = parseArgs(process.argv.slice(2))
  if (opts.list) {
    for (const p of PLATFORMS) console.log(p.name)
    console.log(MAIN_PACKAGE)
    return
  }

  if (!SEMVER_RE.test(opts.version) || !opts.artifacts || !opts.out) usage()

  const root = fileURLToPath(new URL("../", import.meta.url))
  const sdkDir = join(root, "sdk", "ts")
  const distDir = join(sdkDir, "dist")
  const licensePath = join(root, "LICENSE")
  const readmePath = join(sdkDir, "README.md")
  const artifactsDir = resolve(opts.artifacts)
  const outDir = resolve(opts.out)

  const selected = opts.platformsArg
    ? opts.platformsArg.split(",").map((raw) => {
        const id = raw.trim()
        const found = PLATFORMS.find((p) => p.id === id)
        if (!found) throw new Error(`unknown platform: ${id}`)
        return found
      })
    : [...PLATFORMS]

  if (selected.length === 0) throw new Error("no platforms selected")

  assertNonEmptyFile(licensePath, "LICENSE")
  assertNonEmptyFile(readmePath, "sdk/ts/README.md")
  for (const entry of ENTRYPOINTS) {
    assertNonEmptyFile(join(distDir, `${entry}.js`), `built JS (${entry}.js)`)
    assertNonEmptyFile(join(distDir, `${entry}.d.ts`), `built declaration (${entry}.d.ts)`)
  }

  for (const spec of selected) {
    const libPath = join(artifactsDir, spec.id, spec.lib)
    const hdrPath = join(artifactsDir, spec.id, "blood_p2p.h")
    assertNonEmptyFile(libPath, `${spec.id} library`)
    assertNonEmptyFile(hdrPath, `${spec.id} header`)
    assertBinaryFormat(libPath, spec)
  }

  mkdirSync(outDir, { recursive: true })
  const stage = mkdtempSync(join(outDir, ".stage-"))
  try {
    for (const spec of selected) {
      const dir = join(stage, spec.id)
      mkdirSync(dir, { recursive: true })
      const meta: Record<string, unknown> = {
        name: spec.name,
        version: opts.version,
        license: "MIT",
        description: `Prebuilt blood-p2p native library for ${spec.id}.`,
        repository: REPOSITORY,
        publishConfig: { access: "public" },
        os: [spec.os],
        cpu: [spec.cpu],
        ...(spec.libc ? { libc: [spec.libc] } : {}),
        files: [spec.lib, "blood_p2p.h", "README.md", "LICENSE"],
      }
      writeJson(join(dir, "package.json"), meta)
      copyFileSync(join(artifactsDir, spec.id, spec.lib), join(dir, spec.lib))
      chmodSync(join(dir, spec.lib), spec.os === "win32" ? 0o644 : 0o755)
      copyFileSync(join(artifactsDir, spec.id, "blood_p2p.h"), join(dir, "blood_p2p.h"))
      copyFileSync(licensePath, join(dir, "LICENSE"))
      writeFileSync(
        join(dir, "README.md"),
        `# \`${spec.name}\`\n\nPrebuilt \`${spec.lib}\` and \`blood_p2p.h\` for [\`${MAIN_PACKAGE}\`](https://www.npmjs.com/package/${MAIN_PACKAGE}) on \`${spec.id}\`.\n\nInstall \`${MAIN_PACKAGE}\` instead of this package directly:\n\n\`\`\`sh\nbun add ${MAIN_PACKAGE}\n\`\`\`\n`,
      )
      packDir(dir, outDir, opts.dryRun)
    }

    const srcPkg = JSON.parse(readFileSync(join(sdkDir, "package.json"), "utf8")) as Record<string, unknown>
    if (srcPkg.name !== MAIN_PACKAGE) {
      throw new Error(`expected sdk/ts/package.json name ${MAIN_PACKAGE}, got ${String(srcPkg.name)}`)
    }
    const optionalDependencies: Record<string, string> = {}
    for (const spec of PLATFORMS) {
      optionalDependencies[spec.name] = opts.version
    }

    const mainDir = join(stage, "p2p")
    mkdirSync(mainDir, { recursive: true })
    const mainMeta = {
      name: MAIN_PACKAGE,
      version: opts.version,
      type: srcPkg.type,
      license: "MIT",
      description: srcPkg.description,
      repository: REPOSITORY,
      publishConfig: { access: "public" },
      sideEffects: false,
      files: ["dist", "README.md", "LICENSE"],
      exports: srcPkg.exports,
      optionalDependencies,
    }
    writeJson(join(mainDir, "package.json"), mainMeta)
    cpSync(distDir, join(mainDir, "dist"), { recursive: true })
    copyFileSync(readmePath, join(mainDir, "README.md"))
    copyFileSync(licensePath, join(mainDir, "LICENSE"))
    packDir(mainDir, outDir, opts.dryRun)
  } finally {
    rmSync(stage, { recursive: true, force: true })
  }
}

main()
