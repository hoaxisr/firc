import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import type { Exchange } from "../../src/modules/groups/exchange.ts";
import { installSvelteRunesMocks } from "../mocks/setup-svelte-runes";

installSvelteRunesMocks();
Object.defineProperty(globalThis, "localStorage", {
  value: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
  configurable: true,
  writable: true,
});
(globalThis as any).window = {
  dispatchEvent: () => true,
  addEventListener: () => {},
  removeEventListener: () => {},
};

const { MockStrategies } = await import("../../dev/strategies");
const { addPicked, judge, ownWithFiles, pinCheck, pinsOf, readDecoys, roomFault } =
  await import("../../src/modules/groups/exchange-strategies.ts");

const t = (key: string) => key;
const split = (pos: number) => `--lua-desync=multisplit:pos=${pos}`;
const fake = (blob: string) =>
  `--lua-desync=fake:blob=${blob}:tcp_md5 --lua-desync=multisplit:pos=2`;
const quic = (n: number) =>
  `--filter-udp=443 --lua-desync=fake:blob=fake_default_quic:repeats=${n}`;
const decoy = (name: string, bytes: string) => ({ name, data: btoa(bytes) });

type Own = { name: string; text: string }[];

function router(own: Own = [], decoys: { name: string; data: string }[] = []) {
  const mock = new MockStrategies({
    own,
    files: decoys.map(({ name, data }) => ({ name, data, size: atob(data).length, at: 1 })),
    now: () => 1790000000,
  });
  const asked: string[] = [];
  const state = { mock, asked, down: "", posted: [] as Own };
  (globalThis as any).fetch = async (url: string, init: RequestInit = {}) => {
    const path = url.replace(/^.*\/api\/v1/, "");
    const method = init.method ?? "GET";
    const body = init.body ? JSON.parse(String(init.body)) : undefined;
    asked.push(`${method} ${path}`);
    if (state.down && path.startsWith(state.down)) throw new TypeError("no route to host");
    const name = path.split("/").at(-1)!;
    const answer =
      path === "/strategies/parse"
        ? mock.parse(body.text)
        : path === "/strategies" && method === "POST"
          ? ((state.posted = body.strategies), mock.add(body.strategies))
          : path === "/strategies"
            ? { status: 200, body: mock.rows([], true) }
            : path === "/strategy-files"
              ? { status: 200, body: mock.listFiles() }
              : method === "PUT"
                ? mock.putFile(name, body.data)
                : mock.readFile(name);
    return new Response(answer.body ? JSON.stringify(answer.body) : null, {
      status: answer.status,
    });
  };
  return state;
}

const file = (
  strategies: { name: string; text: string; files?: string[] }[],
  files: { name: string; data: string }[] = [],
): Exchange => ({
  groups: [],
  strategies: strategies.map((s) => ({ files: [], ...s })),
  files,
  oldLists: { count: 0, urls: [] },
});

const names = (list: { name: string }[]) => list.map(({ name }) => name);

describe("the strategies of a file", () => {
  const original = globalThis.fetch;
  const complain = console.error;
  beforeEach(() => (console.error = () => {}));
  afterEach(() => {
    globalThis.fetch = original;
    console.error = complain;
  });

  it("are new, mine already, built in, or broken", async () => {
    router([{ name: "mine", text: split(7) }]);
    const { rows } = await judge(
      file([
        { name: "fresh", text: split(9) },
        { name: "theirs", text: split(7) },
        { name: "golden", text: "--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000" },
        { name: "again", text: ` ${split(9)}\n` },
        { name: "two", text: `${split(3)} --new ${split(4)}` },
        { name: "odd", text: "--lua-desync=nonesuch" },
        { name: "none", text: "just words" },
      ]),
      t,
    );
    assert.deepStrictEqual(rows.get("fresh"), {
      kind: "new",
      as: "fresh",
      upload: [],
      proto: "tcp",
    });
    assert.deepStrictEqual(rows.get("theirs"), { kind: "same", id: "user:mine" });
    assert.deepStrictEqual(rows.get("golden"), { kind: "same", id: "golden:5" });
    assert.deepStrictEqual(rows.get("again"), { kind: "twin", of: "fresh" });
    for (const name of ["two", "odd", "none"]) {
      const row = rows.get(name)!;
      assert.strictEqual(row.kind, "no", name);
      assert.ok(row.kind === "no" && row.why.length > 0, name);
    }
  });

  it("get a free name when theirs is taken by another text", async () => {
    const long = "a".repeat(32);
    router([
      { name: "fast", text: split(3) },
      { name: "fast-2", text: split(4) },
      { name: long, text: split(5) },
    ]);
    const { rows } = await judge(
      file([
        { name: "fast", text: split(8) },
        { name: long, text: split(9) },
        { name: "fast-3", text: split(10) },
      ]),
      t,
    );
    const as = [...rows.values()].map((row) => row.kind === "new" && row.as);
    assert.deepStrictEqual(as, ["fast-3", `${"a".repeat(30)}-2`, "fast-3-2"]);
  });

  it("need a decoy that is carried, or here with the same bytes", async () => {
    router([], [decoy("same.bin", "abc"), decoy("other.bin", "abc")]);
    const { rows } = await judge(
      file(
        [
          { name: "carried", text: fake("new.bin"), files: ["new.bin"] },
          { name: "here", text: fake("same.bin"), files: ["same.bin"] },
          { name: "another", text: fake("other.bin"), files: ["other.bin"] },
          { name: "absent", text: fake("gone.bin"), files: ["gone.bin"] },
          { name: "by-hand", text: `${fake("new.bin")} --lua-desync=multisplit:pos=3` },
        ],
        [decoy("new.bin", "1"), decoy("same.bin", "abc"), decoy("other.bin", "xyz")],
      ),
      t,
    );
    const uploads = [...rows].map(([name, row]) => [name, row.kind === "new" ? row.upload : "no"]);
    assert.deepStrictEqual(uploads, [
      ["carried", ["new.bin"]],
      ["here", []],
      ["another", "no"],
      ["absent", "no"],
      ["by-hand", ["new.bin"]],
    ]);
  });

  it("bring a decoy the strategy can also do without", async () => {
    router();
    const text = `--lua-desync=fake:blob=new.bin:optional:tcp_md5 ${split(2)}`;
    const { rows } = await judge(
      file([{ name: "a", text, files: ["new.bin"] }], [decoy("new.bin", "1")]),
      t,
    );
    const row = rows.get("a")!;
    assert.deepStrictEqual(row.kind === "new" && row.upload, ["new.bin"]);
  });

  it("say how many fit", async () => {
    router(
      Array.from({ length: 63 }, (_, i) => ({
        name: `s${i}`,
        text: i < 20 ? quic(i + 2) : split(i + 100),
      })),
      Array.from({ length: 31 }, (_, i) => decoy(`f${i}`, "x")),
    );
    const judged = await judge(
      file(
        [
          { name: "a", text: split(1) },
          { name: "b", text: split(3) },
          { name: "same", text: split(120) },
        ],
        [],
      ),
      t,
    );
    assert.strictEqual(roomFault(judged, ["a", "same"], t), "");
    assert.strictEqual(
      roomFault(judged, ["a", "b"], t),
      "There is room for 1 more strategies, 2 are ticked",
    );
    const roomy = { ...judged, free: 9 };
    const row = (upload: string[], proto: "tcp" | "quic") =>
      ({ kind: "new", as: "x", upload, proto }) as const;
    const two = (one: ReturnType<typeof row>, other: ReturnType<typeof row>) =>
      roomFault(
        {
          ...roomy,
          rows: new Map([
            ["a", one],
            ["b", other],
          ]),
        },
        ["a", "b"],
        t,
      );
    assert.strictEqual(
      two(row([], "quic"), row([], "quic")),
      "There is room for 1 more QUIC strategies, 2 are ticked",
    );
    assert.strictEqual(
      two(row(["p"], "tcp"), row(["q"], "tcp")),
      "There is room for 1 more files, the ticked strategies need 2",
    );
    assert.strictEqual(two(row(["p"], "tcp"), row(["p"], "tcp")), "");
  });

  it("are not judged when the router cannot be asked", async () => {
    const daemon = router();
    for (const down of ["/strategies", "/strategy-files", "/strategies/parse"]) {
      daemon.down = down;
      await assert.rejects(judge(file([{ name: "a", text: split(1) }]), t), down);
    }
  });

  it("land with their decoys first, under their new names, in one request", async () => {
    const daemon = router([{ name: "a", text: split(3) }]);
    const content = file(
      [
        { name: "a", text: fake("new.bin"), files: ["new.bin"] },
        { name: "b", text: split(9) },
        { name: "left", text: split(10) },
      ],
      [decoy("new.bin", "1")],
    );
    const judged = await judge(content, t);
    daemon.asked.length = 0;
    assert.strictEqual(await addPicked(content, judged, ["a", "b"]), "");
    assert.deepStrictEqual(daemon.asked.slice(0, 2), [
      "PUT /strategy-files/new.bin",
      "POST /strategies",
    ]);
    assert.deepStrictEqual(daemon.posted, [
      { name: "a-2", text: fake("new.bin") },
      { name: "b", text: split(9) },
    ]);
    assert.deepStrictEqual(names(daemon.mock.own), ["a", "a-2", "b"]);
    assert.deepStrictEqual(ownWithFiles()[1], {
      name: "a-2",
      text: fake("new.bin"),
      files: ["new.bin"],
    });
    assert.deepStrictEqual(await readDecoys(["new.bin", "new.bin"]), [decoy("new.bin", "1")]);
    assert.deepStrictEqual(
      [...pinsOf(judged, ["a", "b"])],
      [
        ["user:a", "user:a-2"],
        ["user:b", "user:b"],
      ],
    );
  });

  it("stop at a refused decoy, but not at one that ships with firc", async () => {
    const daemon = router();
    const content = file([{ name: "a", text: split(9) }], [decoy("x", "1"), decoy("y", "2")]);
    const judged = await judge(content, t);
    const needs = (upload: string[]) => ({
      ...judged,
      rows: new Map([["a", { kind: "new", as: "a", upload, proto: "tcp" } as const]]),
    });
    daemon.mock.putFile = (name: string) => ({
      status: 409,
      body: { error: "no", code: name === "x" ? "shipped" : "files_full" },
    });
    assert.match(await addPicked(content, needs(["x", "y"]), ["a"]), /^y: ./);
    assert.deepStrictEqual(names(daemon.mock.own), []);
    assert.strictEqual(await addPicked(content, needs(["x"]), ["a"]), "");
    assert.deepStrictEqual(names(daemon.mock.own), ["a"]);
  });

  it("name the refused strategy and leave the router as it was", async () => {
    const daemon = router();
    const content = file([
      { name: "a", text: split(9) },
      { name: "b", text: split(10) },
    ]);
    const judged = await judge(content, t);
    daemon.mock.add([{ name: "b", text: split(11) }]);
    assert.match(await addPicked(content, judged, ["a", "b"]), /^b: ./);
    assert.deepStrictEqual(names(daemon.mock.own), ["b"]);
  });

  it("take one of two written differently, and its pins with it", async () => {
    const daemon = router();
    const content = file([
      { name: "a", text: split(9) },
      { name: "b", text: `--filter-tcp=443 ${split(9)}` },
      { name: "c", text: split(10) },
      { name: "d", text: `--filter-tcp=443 ${split(11)}` },
    ]);
    const judged = await judge(content, t);
    const all = ["a", "b", "c", "d"];
    assert.deepStrictEqual(
      all.map((name) => judged.rows.get(name)?.kind),
      Array(4).fill("new"),
    );
    daemon.mock.add([{ name: "mine", text: split(11) }]);
    assert.strictEqual(await addPicked(content, judged, all), "");
    assert.deepStrictEqual(names(daemon.mock.own), ["mine", "a", "c"]);
    assert.deepStrictEqual(
      [...pinsOf(judged, all).values()],
      ["user:a", "user:a", "user:c", "user:mine"],
    );
  });

  it("are refused over the length of one text", async () => {
    router();
    const { rows } = await judge(file([{ name: "a", text: split(1) + " ".repeat(16384) }]), t);
    const row = rows.get("a")!;
    assert.match(row.kind === "no" ? row.why : "", /at most 16384 bytes/);
  });

  it("give pins only to what is here or was ticked", async () => {
    router([{ name: "mine", text: split(7) }]);
    const judged = await judge(
      file([
        { name: "fresh", text: split(9) },
        { name: "copy", text: split(9) },
        { name: "theirs", text: split(7) },
        { name: "odd", text: "words" },
      ]),
      t,
    );
    assert.deepStrictEqual([...pinsOf(judged, [])], [["user:theirs", "user:mine"]]);
    assert.deepStrictEqual(
      [...pinsOf(judged, ["fresh"])],
      [
        ["user:fresh", "user:fresh"],
        ["user:copy", "user:fresh"],
        ["user:theirs", "user:mine"],
      ],
    );
    const can = pinCheck(judged);
    assert.deepStrictEqual(
      [
        can("user:fresh", "tcp"),
        can("user:fresh", "quic"),
        can("user:mine", "tcp"),
        can("golden:5", "tcp"),
        can("golden:5", "quic"),
        can("quic:3", "quic"),
        can("golden:99", "tcp"),
        can("none", "quic"),
      ],
      [true, false, true, true, false, true, false, true],
    );
  });
});
