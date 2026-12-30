// p2p-relay: STUN/TURN + WebSocket signaling relay deployed to Inferno.
//
//   ./deploy.sh dev        build p2p-relay (--release) and register it in the dev Inferno bucket

const build = thermite.plugin("thermite:build", {})
const random = thermite.plugin("thermite:random", {})
const inferno = thermite.plugin("github.com/anomalyco/inferno/thermite")

const binary = build.Build("p2p-relay", {
  cwd: ".",
  command: ["bash", "scripts/build-relay.sh", "./out/p2p-relay"],
  inherit: ["HOME"],
  // Watch only source directories and workspace.blood (never .blood/ or .build/ caches).
  inputs: [
    thermite.asset("./workspace.blood"),
    thermite.asset("./package.lock"),
    thermite.asset("./scripts/blood-rev"),
    thermite.asset("./scripts/build-relay.sh"),
    thermite.asset("./pkg/p2p_core"),
    thermite.asset("./pkg/p2p_stun"),
    thermite.asset("./pkg/p2p_ice"),
    thermite.asset("./pkg/p2p_relay"),
    thermite.asset("./pkg/p2p_relay_srv"),
  ],
  output: "./out/p2p-relay",
  timeoutMs: 600000,
})

const hexSecret = {
  length: 64,
  upper: false,
  lower: false,
  numeric: false,
  special: true,
  overrideSpecial: "0123456789abcdef",
}
const turnAuthSecret = random.Password("turn-auth-secret", hexSecret)
const turnNonceSecret = random.Password("turn-nonce-secret", hexSecret)
const clusterSecret = random.Password("cluster-secret", hexSecret)

const host = thermite.stage === "production" ? "p2p.anoma.ly" : "p2p.dev.anoma.ly"

const relay = inferno.App("p2p-relay", {
  artifact: { path: binary.path, hash: binary.hash },
  routes: [{ host }],
  udp: [{ port: 3478 }, { ports: "49152-65535" }],
  env: {
    TURN_REALM: host,
    TURN_AUTH_SECRET: turnAuthSecret.result,
    TURN_NONCE_SECRET: turnNonceSecret.result,
    CLUSTER_SECRET: clusterSecret.result,
  },
})

export const fleet = relay.fleet
export const version = relay.version
export const sha256 = relay.sha256