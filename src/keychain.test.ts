import assert from "node:assert/strict"
import { describe, it } from "node:test"
import {
  writeFileSync,
  mkdirSync,
  rmSync,
  readdirSync,
  statSync,
  existsSync,
} from "node:fs"
import { readFileSync } from "node:fs"
import { join, resolve } from "node:path"
import { tmpdir } from "node:os"
import {
  buildAccountLabels,
  readAllClaudeAccounts,
  refreshAccount,
} from "./keychain.ts"

// Mirrors the parseCredentials logic from keychain.ts for unit testing
function parseCredentials(raw: string): {
  accessToken: string
  refreshToken: string
  expiresAt: number
  subscriptionType?: string
} | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    return null
  }

  const data = (parsed as { claudeAiOauth?: unknown }).claudeAiOauth ?? parsed
  const creds = data as {
    accessToken?: unknown
    refreshToken?: unknown
    expiresAt?: unknown
    subscriptionType?: unknown
    mcpOAuth?: unknown
  }

  if ((parsed as { mcpOAuth?: unknown }).mcpOAuth && !creds.accessToken) {
    return null
  }

  if (
    typeof creds.accessToken !== "string" ||
    typeof creds.refreshToken !== "string" ||
    typeof creds.expiresAt !== "number"
  ) {
    return null
  }

  return {
    accessToken: creds.accessToken,
    refreshToken: creds.refreshToken,
    expiresAt: creds.expiresAt,
    subscriptionType:
      typeof creds.subscriptionType === "string"
        ? creds.subscriptionType
        : undefined,
  }
}

// Mirrors listClaudeKeychainServices regex logic for unit testing
function extractServicesFromDump(output: string): string[] {
  const PRIMARY = "Claude Code-credentials"
  const services: string[] = []
  const seen = new Set<string>()

  const re = /"Claude Code-credentials(?:-[0-9a-f]+)?"/g
  let m = re.exec(output)
  while (m !== null) {
    const svc = m[0].slice(1, -1)
    if (!seen.has(svc)) {
      seen.add(svc)
      services.push(svc)
    }
    m = re.exec(output)
  }

  const ordered: string[] = []
  if (seen.has(PRIMARY)) ordered.push(PRIMARY)
  for (const svc of services) {
    if (svc !== PRIMARY) ordered.push(svc)
  }
  return ordered
}

function readCredentialsFile(credPath: string): {
  accessToken: string
  refreshToken: string
  expiresAt: number
} | null {
  try {
    const raw = readFileSync(credPath, "utf-8")
    return parseCredentials(raw)
  } catch {
    return null
  }
}

describe("parseCredentials", () => {
  it("parses credentials with claudeAiOauth wrapper", () => {
    const raw = JSON.stringify({
      claudeAiOauth: {
        accessToken: "at-123",
        refreshToken: "rt-456",
        expiresAt: 1700000000000,
        scopes: ["user:inference"],
        subscriptionType: "pro",
        rateLimitTier: "default_claude_ai",
      },
    })
    const result = parseCredentials(raw)
    assert.ok(result)
    assert.equal(result.accessToken, "at-123")
    assert.equal(result.refreshToken, "rt-456")
    assert.equal(result.expiresAt, 1700000000000)
    assert.equal(result.subscriptionType, "pro")
  })

  it("parses credentials at root level", () => {
    const raw = JSON.stringify({
      accessToken: "at-789",
      refreshToken: "rt-012",
      expiresAt: 1700000000000,
    })
    const result = parseCredentials(raw)
    assert.ok(result)
    assert.equal(result.accessToken, "at-789")
    assert.equal(result.refreshToken, "rt-012")
    assert.equal(result.expiresAt, 1700000000000)
  })

  it("subscriptionType is undefined when not present", () => {
    const raw = JSON.stringify({
      accessToken: "at",
      refreshToken: "rt",
      expiresAt: 1700000000000,
    })
    const result = parseCredentials(raw)
    assert.ok(result)
    assert.equal(result.subscriptionType, undefined)
  })

  it("returns null for MCP-only entries", () => {
    const raw = JSON.stringify({
      mcpOAuth: {
        "neon|abc123": {
          serverName: "neon",
          accessToken: "some-token",
          expiresAt: 1700000000000,
        },
      },
    })
    assert.equal(parseCredentials(raw), null)
  })

  it("returns null for missing accessToken", () => {
    assert.equal(
      parseCredentials(JSON.stringify({ refreshToken: "rt", expiresAt: 123 })),
      null,
    )
  })

  it("returns null for missing refreshToken", () => {
    assert.equal(
      parseCredentials(JSON.stringify({ accessToken: "at", expiresAt: 123 })),
      null,
    )
  })

  it("returns null for missing expiresAt", () => {
    assert.equal(
      parseCredentials(
        JSON.stringify({ accessToken: "at", refreshToken: "rt" }),
      ),
      null,
    )
  })

  it("returns null for wrong types", () => {
    assert.equal(
      parseCredentials(
        JSON.stringify({
          accessToken: 123,
          refreshToken: "rt",
          expiresAt: 456,
        }),
      ),
      null,
    )
  })

  it("returns null for invalid JSON", () => {
    assert.equal(parseCredentials("not json {{{"), null)
  })

  it("returns null for empty string", () => {
    assert.equal(parseCredentials(""), null)
  })
})

describe("keychain service discovery", () => {
  const SAMPLE_DUMP = `
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="Claude Code-credentials-e8dc196c"
    "svce"<blob>="Claude Code-credentials-e8dc196c"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="Claude Code-credentials-b28bbb7c"
    "svce"<blob>="Claude Code-credentials-b28bbb7c"
keychain: "/Users/test/Library/Keychains/login.keychain-db"
version: 512
class: "genp"
attributes:
    0x00000007 <blob>="Claude Code-credentials"
    "svce"<blob>="Claude Code-credentials"
  `

  it("discovers all Claude Code-credentials* services", () => {
    const services = extractServicesFromDump(SAMPLE_DUMP)
    assert.ok(services.includes("Claude Code-credentials"))
    assert.ok(services.includes("Claude Code-credentials-e8dc196c"))
    assert.ok(services.includes("Claude Code-credentials-b28bbb7c"))
    assert.equal(services.length, 3)
  })

  it("puts the primary service first", () => {
    assert.equal(
      extractServicesFromDump(SAMPLE_DUMP)[0],
      "Claude Code-credentials",
    )
  })

  it("deduplicates entries that appear twice (svce and blob line)", () => {
    const services = extractServicesFromDump(SAMPLE_DUMP)
    assert.equal(
      services.filter((s) => s === "Claude Code-credentials").length,
      1,
    )
    assert.equal(
      services.filter((s) => s === "Claude Code-credentials-b28bbb7c").length,
      1,
    )
  })

  it("ignores non-Claude-Code keychain entries", () => {
    const dump = `
    0x00000007 <blob>="Some Other Service"
    "svce"<blob>="Some Other Service"
    0x00000007 <blob>="Claude Code-credentials"
    `
    assert.deepEqual(extractServicesFromDump(dump), ["Claude Code-credentials"])
  })

  it("returns empty array for a dump with no Claude Code entries", () => {
    assert.deepEqual(extractServicesFromDump("no relevant entries here"), [])
  })

  it("does not match uppercase hex suffixes", () => {
    assert.deepEqual(
      extractServicesFromDump(
        `"svce"<blob>="Claude Code-credentials-B28BBB7C"`,
      ),
      [],
    )
  })

  it("does not match arbitrary word suffixes", () => {
    assert.deepEqual(
      extractServicesFromDump(
        `"svce"<blob>="Claude Code-credentials-myaccount"`,
      ),
      [],
    )
  })

  it("handles a dump where primary service appears after suffixed ones", () => {
    const dump = `
    "svce"<blob>="Claude Code-credentials-b28bbb7c"
    "svce"<blob>="Claude Code-credentials"
    `
    const services = extractServicesFromDump(dump)
    assert.equal(services[0], "Claude Code-credentials")
    assert.equal(services[1], "Claude Code-credentials-b28bbb7c")
  })

  it("handles all five real-world suffixes from a populated keychain", () => {
    const dump = `
    "svce"<blob>="Claude Code-credentials"
    "svce"<blob>="Claude Code-credentials-e8dc196c"
    "svce"<blob>="Claude Code-credentials-3519e293"
    "svce"<blob>="Claude Code-credentials-b3d57fec"
    "svce"<blob>="Claude Code-credentials-b28bbb7c"
    `
    const services = extractServicesFromDump(dump)
    assert.equal(services.length, 5)
    assert.equal(services[0], "Claude Code-credentials")
  })
})

const makeAccountCreds = (
  sub?: string,
): {
  accessToken: string
  refreshToken: string
  expiresAt: number
  subscriptionType?: string
} => ({
  accessToken: "at",
  refreshToken: "rt",
  expiresAt: 9999999999999,
  subscriptionType: sub,
})

describe("account labelling", () => {
  it("uses subscription type as label when available", () => {
    assert.equal(buildAccountLabels([makeAccountCreds("pro")])[0], "Claude Pro")
    assert.equal(buildAccountLabels([makeAccountCreds("max")])[0], "Claude Max")
    assert.equal(
      buildAccountLabels([makeAccountCreds("free")])[0],
      "Claude Free",
    )
  })

  it("capitalises the subscription tier", () => {
    assert.equal(buildAccountLabels([makeAccountCreds("pro")])[0], "Claude Pro")
  })

  it("falls back to 'Claude' when no subscription type", () => {
    assert.equal(buildAccountLabels([makeAccountCreds()])[0], "Claude")
  })

  it("deduplicates labels with counter when multiple accounts share a tier", () => {
    const labels = buildAccountLabels([
      makeAccountCreds("pro"),
      makeAccountCreds("pro"),
      makeAccountCreds("max"),
    ])
    assert.deepEqual(labels, ["Claude Pro 1", "Claude Pro 2", "Claude Max"])
  })

  it("keeps single account of each tier un-numbered", () => {
    assert.deepEqual(
      buildAccountLabels([makeAccountCreds("pro"), makeAccountCreds("max")]),
      ["Claude Pro", "Claude Max"],
    )
  })

  it("handles three accounts of the same tier", () => {
    assert.deepEqual(
      buildAccountLabels([
        makeAccountCreds("pro"),
        makeAccountCreds("pro"),
        makeAccountCreds("pro"),
      ]),
      ["Claude Pro 1", "Claude Pro 2", "Claude Pro 3"],
    )
  })

  it("handles mixed known and unknown subscription types", () => {
    assert.deepEqual(
      buildAccountLabels([
        makeAccountCreds(),
        makeAccountCreds("pro"),
        makeAccountCreds(),
      ]),
      ["Claude 1", "Claude Pro", "Claude 2"],
    )
  })
})

// Mirrors listCredentialDirectories logic from keychain.ts for unit testing
function listCredentialDirectories(
  homeDir: string,
  configDirEnv?: string,
): string[] {
  const dirs: string[] = []
  const seen = new Set<string>()

  try {
    const entries = readdirSync(homeDir)
    for (const entry of entries) {
      const name = typeof entry === "string" ? entry : entry.toString()
      if (name !== ".claude" && !name.startsWith(".claude-")) continue
      const full = resolve(homeDir, name)
      try {
        if (!statSync(full).isDirectory()) continue
      } catch {
        continue
      }
      if (!existsSync(join(full, ".credentials.json"))) continue
      seen.add(full)
      dirs.push(full)
    }
  } catch {
    // home directory unreadable
  }

  const primary = resolve(homeDir, ".claude")
  dirs.sort((a, b) => {
    if (a === primary) return -1
    if (b === primary) return 1
    return a.localeCompare(b)
  })

  if (configDirEnv) {
    const resolved = resolve(configDirEnv)
    if (seen.has(resolved)) {
      const idx = dirs.indexOf(resolved)
      if (idx > 0) {
        dirs.splice(idx, 1)
        dirs.unshift(resolved)
      }
    } else {
      try {
        if (
          statSync(resolved).isDirectory() &&
          existsSync(join(resolved, ".credentials.json"))
        ) {
          dirs.unshift(resolved)
        }
      } catch {
        // invalid config dir
      }
    }
  }

  return dirs
}

describe("credential directory discovery", () => {
  const makeTmpHome = (): string => {
    const dir = join(tmpdir(), `claude-dir-test-${process.pid}-${Date.now()}`)
    mkdirSync(dir, { recursive: true })
    return dir
  }

  const validCreds = JSON.stringify({
    claudeAiOauth: {
      accessToken: "at",
      refreshToken: "rt",
      expiresAt: 1700000000000,
    },
  })

  const makeCredDir = (parent: string, name: string): string => {
    const dir = join(parent, name)
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, ".credentials.json"), validCreds)
    return dir
  }

  it("discovers .claude directory with credentials", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    const result = listCredentialDirectories(home)
    assert.equal(result.length, 1)
    assert.equal(result[0], join(home, ".claude"))
    rmSync(home, { recursive: true, force: true })
  })

  it("discovers multiple credential directories", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    makeCredDir(home, ".claude-work")
    makeCredDir(home, ".claude-personal")
    const result = listCredentialDirectories(home)
    assert.equal(result.length, 3)
    rmSync(home, { recursive: true, force: true })
  })

  it("skips directories without .credentials.json", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    mkdirSync(join(home, ".claude-empty"), { recursive: true })
    const result = listCredentialDirectories(home)
    assert.equal(result.length, 1)
    assert.equal(result[0], join(home, ".claude"))
    rmSync(home, { recursive: true, force: true })
  })

  it("skips non-directory entries (files named .claude-*)", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    writeFileSync(join(home, ".claude-file"), "not a directory")
    const result = listCredentialDirectories(home)
    assert.equal(result.length, 1)
    assert.equal(result[0], join(home, ".claude"))
    rmSync(home, { recursive: true, force: true })
  })

  it("returns .claude first, then .claude-* alphabetically", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude-zebra")
    makeCredDir(home, ".claude")
    makeCredDir(home, ".claude-alpha")
    const result = listCredentialDirectories(home)
    assert.deepEqual(result, [
      join(home, ".claude"),
      join(home, ".claude-alpha"),
      join(home, ".claude-zebra"),
    ])
    rmSync(home, { recursive: true, force: true })
  })

  it("CLAUDE_CONFIG_DIR is prioritized (appears first)", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    makeCredDir(home, ".claude-work")
    const result = listCredentialDirectories(home, join(home, ".claude-work"))
    assert.equal(result[0], join(home, ".claude-work"))
    assert.equal(result.length, 2)
    rmSync(home, { recursive: true, force: true })
  })

  it("CLAUDE_CONFIG_DIR outside ~/.claude* pattern is included", () => {
    const home = makeTmpHome()
    const externalDir = join(
      tmpdir(),
      `claude-external-${process.pid}-${Date.now()}`,
    )
    makeCredDir(home, ".claude")
    makeCredDir(externalDir, "")
    const result = listCredentialDirectories(home, externalDir)
    assert.equal(result[0], externalDir)
    assert.ok(result.includes(join(home, ".claude")))
    rmSync(home, { recursive: true, force: true })
    rmSync(externalDir, { recursive: true, force: true })
  })

  it("CLAUDE_CONFIG_DIR deduplication — no duplicates when matching discovered dir", () => {
    const home = makeTmpHome()
    makeCredDir(home, ".claude")
    const result = listCredentialDirectories(home, join(home, ".claude"))
    assert.equal(result.length, 1)
    assert.equal(result[0], join(home, ".claude"))
    rmSync(home, { recursive: true, force: true })
  })

  it("returns empty array when no credential directories exist", () => {
    const home = makeTmpHome()
    const result = listCredentialDirectories(home)
    assert.deepEqual(result, [])
    rmSync(home, { recursive: true, force: true })
  })

  it("does not match .claude_* (underscore) entries", () => {
    const home = makeTmpHome()
    const underscoreDir = join(home, ".claude_work")
    mkdirSync(underscoreDir, { recursive: true })
    writeFileSync(join(underscoreDir, ".credentials.json"), validCreds)
    const result = listCredentialDirectories(home)
    assert.deepEqual(result, [])
    rmSync(home, { recursive: true, force: true })
  })

  it("does not match .clauderc entries", () => {
    const home = makeTmpHome()
    const rcDir = join(home, ".clauderc")
    mkdirSync(rcDir, { recursive: true })
    writeFileSync(join(rcDir, ".credentials.json"), validCreds)
    const result = listCredentialDirectories(home)
    assert.deepEqual(result, [])
    rmSync(home, { recursive: true, force: true })
  })
})

describe("credentials file fallback", () => {
  const tmpDir = join(tmpdir(), `claude-test-${process.pid}`)

  it("reads valid credentials from a JSON file", () => {
    mkdirSync(tmpDir, { recursive: true })
    const credPath = join(tmpDir, ".credentials.json")
    writeFileSync(
      credPath,
      JSON.stringify({
        claudeAiOauth: {
          accessToken: "file-at",
          refreshToken: "file-rt",
          expiresAt: 1700000000000,
        },
      }),
    )
    const result = readCredentialsFile(credPath)
    assert.deepEqual(result, {
      accessToken: "file-at",
      refreshToken: "file-rt",
      expiresAt: 1700000000000,
      subscriptionType: undefined,
    })
    rmSync(tmpDir, { recursive: true, force: true })
  })

  it("returns null when the file does not exist", () => {
    assert.equal(
      readCredentialsFile(join(tmpDir, "nonexistent", ".credentials.json")),
      null,
    )
  })

  it("returns null when the file contains invalid JSON", () => {
    mkdirSync(tmpDir, { recursive: true })
    const credPath = join(tmpDir, ".credentials.json")
    writeFileSync(credPath, "{ broken json")
    assert.equal(readCredentialsFile(credPath), null)
    rmSync(tmpDir, { recursive: true, force: true })
  })

  it("returns null when the file is valid JSON but missing required fields", () => {
    mkdirSync(tmpDir, { recursive: true })
    const credPath = join(tmpDir, ".credentials.json")
    writeFileSync(
      credPath,
      JSON.stringify({ claudeAiOauth: { accessToken: "only-this" } }),
    )
    assert.equal(readCredentialsFile(credPath), null)
    rmSync(tmpDir, { recursive: true, force: true })
  })
})

describe("refreshAccount with directory path source", () => {
  const validCreds = JSON.stringify({
    claudeAiOauth: {
      accessToken: "dir-at",
      refreshToken: "dir-rt",
      expiresAt: 1700000000000,
      subscriptionType: "pro",
    },
  })

  it("reads .credentials.json from an absolute directory path", () => {
    const dir = join(
      tmpdir(),
      `claude-refresh-test-${process.pid}-${Date.now()}`,
    )
    mkdirSync(dir, { recursive: true })
    writeFileSync(join(dir, ".credentials.json"), validCreds)
    const result = refreshAccount(dir)
    assert.ok(result)
    assert.equal(result.accessToken, "dir-at")
    assert.equal(result.refreshToken, "dir-rt")
    assert.equal(result.expiresAt, 1700000000000)
    assert.equal(result.subscriptionType, "pro")
    rmSync(dir, { recursive: true, force: true })
  })

  it("returns null when directory has no .credentials.json", () => {
    const dir = join(
      tmpdir(),
      `claude-refresh-empty-${process.pid}-${Date.now()}`,
    )
    mkdirSync(dir, { recursive: true })
    const result = refreshAccount(dir)
    assert.equal(result, null)
    rmSync(dir, { recursive: true, force: true })
  })

  it("returns null when directory does not exist", () => {
    const result = refreshAccount(
      join(tmpdir(), "nonexistent-dir-" + Date.now()),
    )
    assert.equal(result, null)
  })

  it("still handles 'file' source for backward compatibility", () => {
    const result = refreshAccount("file")
    assert.ok(result === null || typeof result === "object")
  })
})

describe("account labelling with directory-sourced credentials", () => {
  it("buildAccountLabels works with multiple directory-sourced credentials", () => {
    const labels = buildAccountLabels([
      makeAccountCreds("pro"),
      makeAccountCreds("max"),
      makeAccountCreds(),
    ])
    assert.deepEqual(labels, ["Claude Pro", "Claude Max", "Claude"])
  })
})

const makeCredsJson = (sub: string): string =>
  JSON.stringify({
    claudeAiOauth: {
      accessToken: "at-" + sub,
      refreshToken: "rt-" + sub,
      expiresAt: 9999999999999,
      subscriptionType: sub,
    },
  })

describe("readAllClaudeAccounts integration (Linux)", () => {
  it("discovers multiple credential directories via real function with temp HOME", () => {
    const tempHome = join(
      tmpdir(),
      `claude-integration-${process.pid}-${Date.now()}`,
    )
    mkdirSync(join(tempHome, ".claude"), { recursive: true })
    writeFileSync(
      join(tempHome, ".claude", ".credentials.json"),
      makeCredsJson("pro"),
    )
    mkdirSync(join(tempHome, ".claude-work"), { recursive: true })
    writeFileSync(
      join(tempHome, ".claude-work", ".credentials.json"),
      makeCredsJson("max"),
    )

    const originalHome = process.env.HOME
    try {
      process.env.HOME = tempHome
      const accounts = readAllClaudeAccounts()

      assert.equal(accounts.length, 2)
      assert.ok(accounts[0].source.endsWith("/.claude"))
      assert.ok(accounts[1].source.endsWith("/.claude-work"))
      assert.equal(accounts[0].label, "Claude Pro")
      assert.equal(accounts[1].label, "Claude Max")
      assert.notEqual(accounts[0].source, "file")
      assert.notEqual(accounts[1].source, "file")
      assert.ok(accounts[0].source.startsWith("/"))
      assert.ok(accounts[1].source.startsWith("/"))
    } finally {
      if (originalHome === undefined) {
        delete process.env.HOME
      } else {
        process.env.HOME = originalHome
      }
      rmSync(tempHome, { recursive: true, force: true })
    }
  })

  it("CLAUDE_CONFIG_DIR account appears first", () => {
    const tempHome = join(
      tmpdir(),
      `claude-configdir-${process.pid}-${Date.now()}`,
    )
    mkdirSync(join(tempHome, ".claude"), { recursive: true })
    writeFileSync(
      join(tempHome, ".claude", ".credentials.json"),
      makeCredsJson("pro"),
    )
    mkdirSync(join(tempHome, ".claude-work"), { recursive: true })
    writeFileSync(
      join(tempHome, ".claude-work", ".credentials.json"),
      makeCredsJson("max"),
    )

    const originalHome = process.env.HOME
    const originalConfigDir = process.env.CLAUDE_CONFIG_DIR
    try {
      process.env.HOME = tempHome
      process.env.CLAUDE_CONFIG_DIR = join(tempHome, ".claude-work")
      const accounts = readAllClaudeAccounts()

      assert.ok(accounts[0].source.endsWith("/.claude-work"))
      assert.equal(accounts[0].label, "Claude Max")
    } finally {
      if (originalHome === undefined) {
        delete process.env.HOME
      } else {
        process.env.HOME = originalHome
      }
      if (originalConfigDir === undefined) {
        delete process.env.CLAUDE_CONFIG_DIR
      } else {
        process.env.CLAUDE_CONFIG_DIR = originalConfigDir
      }
      rmSync(tempHome, { recursive: true, force: true })
    }
  })
})
