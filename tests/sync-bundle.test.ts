import "fake-indexeddb/auto";
import { afterAll, beforeAll, describe, it, expect, vi } from "vitest";
import { SyncService, saveSession, forgetSession } from "../packages/browser/src/sync/service";
import { proofKeys, random } from "../packages/browser/src/sync/crypto";

import { SyncEngine } from "../packages/browser/src/sync/engine";

const keyword = "synthetic private sync keyword";
const issuer = process.env.HAUNT_SYNC_BUNDLE_ISSUER;
describe.skipIf(!issuer)("single-container Nexus on isolated loopback", () => {
  beforeAll(() => {
    expect(issuer).toMatch(/^https:\/\/fixture-[a-f0-9]{24}\.trycloudflare\.com$/);
    const send = globalThis.fetch;
    // The client still signs requests for the advertised issuer. Only their
    // transport goes directly to Nexus inside the shared, offline namespace.
    vi.stubGlobal("fetch", (input: string, init?: RequestInit) => {
      const url = new URL(input);
      if (url.origin !== issuer) throw Error("Unexpected bundle test origin");
      return send("http://127.0.0.1:8090" + url.pathname + url.search, init);
    });
  });
  afterAll(() => vi.unstubAllGlobals());
  it("registers, encrypts and restores a snapshot through the bundled service and private database", async () => {
    const service = new SyncService(issuer!);
    const username = "bundle-check",
      password = "synthetic bundle master " + random();
    await service.register(username, password, await proofKeys(), undefined, keyword);
    const first = await service.signIn(username, password, undefined, keyword);
    const backup = {
      settings: { theme: "frosted" },
      credential: "synthetic-community-secret",
    };
    await service.write(first, backup, 0);
    const fresh = await service.signIn(username, password, undefined, keyword);
    expect((await service.read(fresh)).value).toEqual(backup);
    await service.logout(first);
    await service.logout(fresh);

    // Exercise the production engine against the actual API: empty snapshots
    // publish local data; loss of access must not call the local apply path.
    const local = {
      version: 1 as const,
      createdAt: new Date().toISOString(),
      accounts: [],
      servers: [],
      preferences: { "chatxo-client-preferences-v1": '{"theme":"frosted"}' },
    };
    await service.register("local-survival", password, await proofKeys(), undefined, keyword);
    const session = await service.signIn("local-survival", password, undefined, keyword);
    await saveSession(session);
    let applied = 0;
    const engine = new SyncEngine(session, async () => local, async (value) => {
      expect(value.preferences).toEqual(local.preferences);
      applied++;
    });
    try {
      await engine.sync();
      expect(applied).toBe(1);
      expect((await service.read(session)).value).toMatchObject({ preferences: local.preferences });
      await service.logout(session);
      await expect(engine.sync()).rejects.toMatchObject({ status: 401 });
      expect(applied).toBe(1);
      expect(local.preferences).toEqual({ "chatxo-client-preferences-v1": '{"theme":"frosted"}' });
    } finally {
      await forgetSession();
    }
  }, 90_000);
});
