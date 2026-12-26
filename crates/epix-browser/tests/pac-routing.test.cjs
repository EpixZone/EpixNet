// Exercise the actual generated PAC without building the browser's Rust core.
// Run: node --test crates/epix-browser/tests/pac-routing.test.cjs
// Requires Cargo and the workspace's locked url dependencies in its cache.
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { execFileSync } = require("node:child_process");
const vm = require("node:vm");
const { test } = require("node:test");
const { pathToFileURL, fileURLToPath } = require("node:url");

test("generated PAC URLs preserve native paths and route onion services through Tor", () => {
  const source = fs.readFileSync(path.join(__dirname, "../src/main.rs"), "utf8");
  const extract = (name) => {
    const start = source.indexOf(`fn ${name}(`);
    assert.ok(start >= 0, `missing production ${name}`);
    return source.slice(start, source.indexOf("\n}", start) + 2);
  };
  // Native resolution matches Rust's canonicalize, including Windows 8.3
  // aliases and macOS's /var symlink.
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "epix-pac-regressions-")));
  try {
    // Compile the production functions with the workspace's exact URL library,
    // without building the browser or reimplementing native path conversion.
    const lockfile = fs.readFileSync(path.join(__dirname, "../../../Cargo.lock"), "utf8");
    const urlVersion = lockfile.match(/\[\[package\]\]\r?\nname = "url"\r?\nversion = "([^"]+)"/)[1];
    // pac_url inlines the PAC with base64. Use the series the browser asks for,
    // since the lockfile holds more than one.
    const browserManifest = fs.readFileSync(path.join(__dirname, "../Cargo.toml"), "utf8");
    const base64Series = browserManifest.match(/^base64 = "([^"]+)"/m)[1];
    const base64Version = [...lockfile.matchAll(/\[\[package\]\]\r?\nname = "base64"\r?\nversion = "([^"]+)"/g)]
      .map(match => match[1])
      .find(version => version.startsWith(`${base64Series}.`));
    assert.ok(base64Version, `no locked base64 ${base64Series}`);
    fs.writeFileSync(path.join(root, "Cargo.toml"), `[package]
name = "epix-pac-regressions"
version = "0.0.0"
edition = "2021"
[dependencies]
base64 = "=${base64Version}"
url = "=${urlVersion}"
`);
    fs.writeFileSync(path.join(root, "Cargo.lock"), lockfile);
    fs.mkdirSync(path.join(root, "src"));
    fs.copyFileSync(path.join(__dirname, "../src/file_url_tests.rs"), path.join(root, "src/file_url_tests.rs"));
    const rust = `use std::{path::Path, net::SocketAddr, io::Write};
${extract("write_profile")}
${extract("file_url")}
${extract("pac_url")}
#[cfg(test)]
mod file_url_tests;
fn main() {
    let root = std::fs::canonicalize(std::env::args().nth(1).unwrap()).unwrap();
    for extensions in [false, true] {
        write_profile(&root.join(extensions.to_string()),
            "127.0.0.1:42429".parse().unwrap(), "127.0.0.1:42328".parse().unwrap(),
            "127.0.0.1:42527".parse().unwrap(),
            "dashboard.epix", true, extensions).unwrap();
    }
}`;
    fs.writeFileSync(path.join(root, "src/main.rs"), rust);
    const manifest = path.join(root, "Cargo.toml");
    const env = { ...process.env, CARGO_TARGET_DIR: path.join(root, "target"),
      CARGO_BUILD_JOBS: "2", CARGO_INCREMENTAL: "0", CARGO_PROFILE_DEV_DEBUG: "0", CARGO_PROFILE_TEST_DEBUG: "0" };
    const cargo = process.env.CARGO || "cargo";
    const options = { env, timeout: 180000, stdio: "pipe" };
    if (process.env.EPIX_TEST_FETCH_DEPS === "1") {
      execFileSync(cargo, ["fetch", "--manifest-path", manifest], options);
    }
    process.stdout.write(execFileSync(cargo, ["test", "--offline", "--manifest-path", manifest], options));
    const profileRoot = path.join(root, "First Last #100%20 Zoë 雪");
    fs.mkdirSync(profileRoot);
    execFileSync(cargo, ["run", "--quiet", "--offline", "--manifest-path", manifest, "--", profileRoot], options);

    for (const extensions of [false, true]) {
      const profile = path.join(profileRoot, String(extensions));
      const prefs = new Map();
      vm.runInNewContext(fs.readFileSync(path.join(profile, "user.js"), "utf8"), {
        user_pref: (key, value) => prefs.set(key, value),
      });
      const pacUrl = prefs.get("network.proxy.autoconfig_url");
      const pacPath = fs.realpathSync.native(path.join(profile, "epix.pac"));
      assert.equal(pacUrl, pathToFileURL(pacPath).href);
      assert.equal(new URL(pacUrl).search, "");
      assert.equal(new URL(pacUrl).hash, "");
      assert.equal(fileURLToPath(pacUrl), pacPath);
      const context = vm.createContext({
        shExpMatch: (host, pattern) => new RegExp(
          "^" + pattern.split("*").map(p => p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$"
        ).test(host),
        dnsDomainLevels: host => host.split(".").length - 1,
      });
      vm.runInContext(fs.readFileSync(fileURLToPath(pacUrl), "utf8"), context);
      const route = host => context.FindProxyForURL(`http://${host}/`, host);
      assert.equal(prefs.get("network.proxy.allow_hijacking_localhost"), false);
      assert.equal(route("a".repeat(56) + ".onion"), "SOCKS5 127.0.0.1:42328",
        `onion service must use Tor with extensions ${extensions ? "on" : "off"}`);
      assert.equal(route("example.com"), "SOCKS5 127.0.0.1:42328");
      assert.equal(route("pretend.onion.example.com"), "SOCKS5 127.0.0.1:42328");
      assert.equal(route("dashboard.epix"), "PROXY 127.0.0.1:42429");
      assert.equal(route("example.i2p"), "PROXY 127.0.0.1:42527");
      for (const name of ["epix.zone", "rpc.epix.zone", "evmrpc.epix.zone", "nested.rpc.epix.zone", "cdn.epix.zone"]) {
        assert.equal(route(name), "SOCKS5 127.0.0.1:42328", name);
      }
      assert.equal(prefs.get("epix.routing.socks_port"), 42328);
      assert.equal(prefs.get("network.proxy.socks5_remote_dns"), true);
      assert.equal(prefs.get("network.proxy.allow_bypass"), false);
      assert.equal(prefs.get("network.proxy.failover_direct"), false);
      assert.equal(prefs.get("network.dns.disablePrefetch"), true);
      for (const name of ["media.peerconnection.enabled", "network.webtransport.enabled", "network.http.http3.enable"]) {
        assert.equal(prefs.get(name), false, name);
      }
      assert.equal(route("127.0.0.1"), "DIRECT");
      for (const host of ["localhost.", "epix-fixture.localhost", "epix-fixture.localhost.", "LOCALHOST", "::1", "[::1]", "127.0.0.2", "127.255.255.255"]) {
        assert.equal(route(host), "DIRECT", `reserved local origin ${host} must stay local`);
      }
      for (const host of ["notlocalhost", "localhost.example", "epix-fixture.localhost.example", "127.attacker.example", "127.256.0.1", "[::ffff:7f00:1]", "198.18.0.1"]) {
        assert.equal(route(host), "SOCKS5 127.0.0.1:42328");
      }
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});
