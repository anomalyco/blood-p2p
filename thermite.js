// mesh-relay: STUN/TURN + WebSocket signaling relay deployed to Inferno.
//
//   ./deploy.sh dev        build mesh-relay (--release) and register it in the dev Inferno bucket

const build = thermite.plugin("thermite:build", {})
const inferno = thermite.plugin("github.com/anomalyco/inferno/thermite")

const binary = build.Build("mesh-relay", {
  cwd: ".",
  command: ["blood", "build", "mesh_relay_srv.main", "--release", "-o", "./out/mesh-relay"],
  inherit: ["HOME"],
  // Watch only source directories and workspace.blood (never .blood/ or .build/ caches).
  inputs: [
    thermite.asset("./workspace.blood"),
    thermite.asset("./pkg/mesh_core"),
    thermite.asset("./pkg/mesh_stun"),
    thermite.asset("./pkg/mesh_ice"),
    thermite.asset("./pkg/mesh_relay"),
    thermite.asset("./pkg/mesh_relay_srv"),
  ],
  output: "./out/mesh-relay",
  timeoutMs: 600000,
})

const relay = inferno.App("mesh-relay", {
  inferno,
  artifact: { path: binary.path, hash: binary.hash },
  routes: [{ host: thermite.stage === "production" ? "relay.inferno.anoma.ly" : "relay.dev.inferno.anoma.ly" }],
  udp: [{ port: 3478 }, { ports: "49152-65535" }],
  secrets: ["TURN_AUTH_SECRET", "TURN_NONCE_SECRET"],
  secretScope: "mesh",
})

export const fleet = relay.fleet
export const version = relay.version
export const sha256 = relay.sha256