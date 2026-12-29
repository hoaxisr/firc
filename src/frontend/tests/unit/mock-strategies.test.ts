import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };

const { MockStrategies } = await import("../../dev/strategies");
const { describe: describeParts } = await import("../../src/modules/tunnels/strategies.ts");

const tr = (key: string) => (ru as Record<string, string>)[key] ?? key;

const store = () => new MockStrategies({ own: [], files: [], now: () => 1790000000 });

const PASTE = `--filter-tcp=443 --filter-l7=tls --hostlist=/opt/etc/nfqws2/user.list
--lua-desync=fake:blob=tls_clienthello_vk_com:tcp_md5 --lua-desync=multisplit:pos=1,midsld
--new
--blob=mine:@/opt/etc/nfqws2/tls_sochi.bin --lua-desync=fake:blob=mine:tcp_md5 --lua-desync=multidisorder:pos=2
--new
--in-range=-s1 --lua-desync=multisplit:pos=2
--new
--filter-udp=443 --lua-desync=fake:blob=fake_default_quic
--new
--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000`;

describe("the mock's strategy routes", () => {
  it("a paste answers one candidate per section, one in each state", () => {
    const s = store();
    const answer = s.parse(PASTE);
    assert.strictEqual(answer.status, 200);
    const { found, free } = answer.body as any;
    assert.deepStrictEqual(
      found.map((c: any) => [c.n, c.state, c.code ?? "", c.arg ?? "", c.same ?? ""]),
      [
        [1, "ok", "", "", ""],
        [2, "file", "file", "tls_sochi.bin", ""],
        [3, "refused", "incoming", "--in-range", ""],
        [4, "ok", "", "", ""],
        [5, "known", "", "", "golden:5"],
      ],
    );
    assert.strictEqual(free, 64);
    assert.deepStrictEqual(found[0].parts, [
      { kind: "fake", arg: "vk.com" },
      { kind: "split", arg: "1,midsld" },
    ]);
    assert.deepStrictEqual(found[0].notes, [{ code: "every_name", arg: "--hostlist" }]);
    assert.strictEqual("notes" in found[4], false);
    assert.strictEqual(s.rows([], true).strategies.filter((r) => r.kind === "user").length, 0);
  });

  it("the warm-up word makes the part warm and not the small window", () => {
    const s = store();
    const partsOf = (text: string) => (s.parse(text).body as any).found[0].parts;
    assert.deepStrictEqual(partsOf("--lua-desync=wssize:wsize=1:scale=1:warm"), [
      { kind: "warm", arg: "" },
    ]);
    assert.deepStrictEqual(partsOf("--lua-desync=wssize:wsize=1:scale=6"), [
      { kind: "window", arg: "" },
    ]);
  });

  it("the last silver ones read as the warm-up, the zeros and the bare cut", () => {
    const rows = store().rows([], true).strategies;
    const partsOf = (id: string) => rows.find((r) => r.id === id)!.parts;
    const cut = { kind: "disorder", arg: "1,midsld" };
    assert.deepStrictEqual(partsOf("silver:18"), [{ kind: "warm", arg: "" }, cut]);
    assert.strictEqual(partsOf("silver:19")[0].kind, "fake");
    assert.deepStrictEqual(partsOf("silver:19").at(-1), cut);
    assert.deepStrictEqual(partsOf("silver:20"), [cut]);
    assert.strictEqual(rows.filter((r) => r.kind === "silver").length, 20);
    assert.strictEqual(
      rows.some((r) => r.id === "silver:21"),
      false,
    );
  });

  it("a strategy carries its notes as codes, those that matter first, eight at most", () => {
    const s = store();
    const few =
      "--qnum=200 --filter-tcp=8443 --hostlist=/x --lua-desync=fake:blob=tls_clienthello_vk_com:badsum:ip_ttl=4";
    const notesOf = (text: string) => (s.parse(text).body as any).found[0].notes;
    assert.deepStrictEqual(notesOf(few), [
      { code: "every_name", arg: "--hostlist" },
      { code: "any_port", arg: "8443" },
      { code: "badsum", arg: "" },
      { code: "ttl", arg: "4" },
      { code: "ignored", arg: "--qnum" },
    ]);
    const words = Array.from({ length: 10 }, (_, i) => `--opt${i}=1`).join(" ");
    const many = notesOf(`${words} --lua-desync=multisplit:pos=3`);
    assert.strictEqual(many.length, 8);
    assert.deepStrictEqual(many.slice(6), [
      { code: "ignored", arg: "--opt6" },
      { code: "more", arg: "3" },
    ]);
    assert.strictEqual(s.add([{ name: "one", text: few }]).status, 201);
    const row = s.rows([], true).strategies.find((r) => r.name === "one")!;
    assert.strictEqual(row.notes?.length, 5);
  });

  it("a missing optional file leaves its stage out or sends zeros, until it is uploaded", () => {
    const s = store();
    const text =
      "--blob=own:@/x/own.bin --lua-desync=fake:blob=own:optional:tcp_md5" +
      " --lua-desync=multisplit:pos=3:seqovl=8:seqovl_pattern=pat.bin:optional";
    const read = () => (s.parse(text).body as any).found[0];
    const cut = [
      { kind: "split", arg: "3" },
      { kind: "overlap", arg: "" },
    ];
    assert.strictEqual(read().state, "ok");
    assert.deepStrictEqual(read().parts, cut);
    assert.deepStrictEqual(read().notes, [
      { code: "skip_blob", arg: "own.bin" },
      { code: "zero_blob", arg: "pat.bin" },
    ]);
    assert.strictEqual("file" in read(), false);
    assert.strictEqual(s.putFile("own.bin", "AAAA").status, 204);
    assert.deepStrictEqual(read().parts, [{ kind: "fake", arg: "" }, ...cut]);
    assert.deepStrictEqual(read().notes, [{ code: "zero_blob", arg: "pat.bin" }]);
    assert.strictEqual(read().file.name, "own.bin");
  });

  it("a file for the overlap that is not optional is needed", () => {
    const { found } = store().parse("--lua-desync=multisplit:pos=3:seqovl=8:seqovl_pattern=pat.bin")
      .body as any;
    assert.deepStrictEqual([found[0].state, found[0].arg], ["file", "pat.bin"]);
  });

  it("a text whose every stage waits for an optional file does nothing", () => {
    const { found } = store().parse("--lua-desync=fake:blob=own.bin:optional").body as any;
    assert.deepStrictEqual([found[0].state, found[0].code], ["refused", "no_tls"]);
  });

  it("a repeat inside one paste is refused with the number of the first", () => {
    const cut = (n: number) => `--lua-desync=multisplit:pos=${n}`;
    const answer = store().parse([cut(70), cut(71), cut(71), cut(71)].join(" --new "));
    assert.deepStrictEqual(
      (answer.body as any).found.map((c: any) => [c.n, c.state, c.code ?? "", c.arg ?? ""]),
      [
        [1, "ok", "", ""],
        [2, "ok", "", ""],
        [3, "refused", "same", "2"],
        [4, "refused", "same", "2"],
      ],
    );
  });

  it("a repeat of a built-in names the first of the paste, and a refused one is no first", () => {
    const golden = "--lua-desync=hostfakesplit:host=google.com:tcp_ts=-1000";
    const cut = "--lua-desync=multisplit:pos=70";
    const paste = [
      golden,
      golden,
      `--filter-tcp=80 ${cut}`,
      `--filter-tcp=443 ${cut}`,
      `--filter-tcp=443 ${cut}`,
    ].join(" --new ");
    assert.deepStrictEqual(
      (store().parse(paste).body as any).found.map((c: any) => [c.state, c.code ?? c.same, c.arg]),
      [
        ["known", "golden:5", undefined],
        ["refused", "same", "1"],
        ["refused", "http", ""],
        ["ok", undefined, undefined],
        ["refused", "same", "4"],
      ],
    );
  });

  it("a paste without a strategy is a 400 with a code", () => {
    const answer = store().parse("hello");
    assert.strictEqual(answer.status, 400);
    assert.strictEqual((answer.body as any).code, "no_tls");
  });

  it("an uploaded file makes the candidate usable and dates it", () => {
    const s = store();
    assert.strictEqual(s.putFile("tls_sochi.bin", btoa("abc")).status, 204);
    const second = (s.parse(PASTE).body as any).found[1];
    assert.strictEqual(second.state, "ok");
    assert.deepStrictEqual(second.file, { name: "tls_sochi.bin", at: 1790000000 });
  });

  it("a file the router cannot read refuses the candidate and offers no upload", () => {
    const s = new MockStrategies({
      own: [],
      files: [],
      unreadable: ["broken.bin"],
      now: () => 1790000000,
    });
    const text = "--lua-desync=fake:blob=broken.bin";
    const { state, code, arg, error, file } = (s.parse(text).body as any).found[0];
    assert.deepStrictEqual(
      [state, code, arg, error, file],
      [
        "refused",
        "io",
        "broken.bin",
        "could not read the file broken.bin: Input/output error",
        undefined,
      ],
    );
  });

  it("adding is all or nothing and names the refused one", () => {
    const s = store();
    const good = { name: "one", text: "--lua-desync=multisplit:pos=3" };
    const refused = s.add([good, { name: "Two", text: "--lua-desync=multisplit:pos=4" }]);
    assert.strictEqual(refused.status, 400);
    assert.deepStrictEqual(
      [(refused.body as any).code, (refused.body as any).name],
      ["name", "Two"],
    );
    assert.strictEqual(s.rows([], true).strategies.filter((r) => r.kind === "user").length, 0);
    assert.deepStrictEqual(s.add([good]), {
      status: 201,
      body: { added: [{ id: "user:one" }] },
    });
    const taken = s.add([{ ...good, text: "--lua-desync=multisplit:pos=5" }]);
    assert.deepStrictEqual([taken.status, (taken.body as any).code], [409, "taken"]);
    const same = s.add([{ ...good, name: "other" }]);
    assert.deepStrictEqual(
      [same.status, (same.body as any).code, (same.body as any).arg],
      [409, "same", "user:one"],
    );
  });

  it("over 64 saved strategies says how many are too many", () => {
    const s = store();
    const many = (from: number, n: number) =>
      Array.from({ length: n }, (_, i) => ({
        name: `s-${from + i}`,
        text: `--lua-desync=multisplit:pos=${100 + from + i}`,
      }));
    assert.strictEqual(s.add(many(1, 63)).status, 201);
    const room = s.add(many(100, 3));
    assert.deepStrictEqual(
      [room.status, (room.body as any).code, (room.body as any).arg],
      [409, "room", "2"],
    );
  });

  it("a saved file with two strategies is refused as several with their number", () => {
    const two = "--lua-desync=multisplit:pos=3 --new --lua-desync=multisplit:pos=4";
    const s = new MockStrategies({ own: [{ name: "copied", text: two }], files: [], now: () => 1 });
    const row = s.rows([], true).strategies.find((r) => r.id === "user:copied");
    assert.deepStrictEqual([row?.code, row?.arg, row?.parts], ["several", "2", []]);
    const refused = s.add([{ name: "both", text: two }]).body as any;
    assert.deepStrictEqual([refused.code, refused.arg], ["several", "2"]);
  });

  it("a fake without a blob is refused by its value, as the parser does", () => {
    const { found } = store().parse("--lua-desync=fake:tcp_md5").body as any;
    assert.deepStrictEqual([found[0].code, found[0].arg], ["value", "blob="]);
  });

  it("files that cannot be used take no place among the 64", () => {
    const text = (n: number) => `--lua-desync=multisplit:pos=${n}`;
    const own = Array.from({ length: 63 }, (_, i) => ({ name: `s-${i}`, text: text(100 + i) }));
    own.push({ name: "broken", text: "--lua-desync=fake:tcp_md5" }, { name: "Bad Name", text: "" });
    const s = new MockStrategies({ own, files: [], now: () => 1 });
    const { free, freeQuic } = s.parse(text(5)).body as any;
    assert.deepStrictEqual([free, freeQuic], [1, 1]);
    assert.strictEqual(s.add([{ name: "last", text: text(5) }]).status, 201);
    const room = s.add([{ name: "over", text: text(6) }]).body as any;
    assert.deepStrictEqual([room.code, room.arg], ["room", "1"]);
  });

  it("a QUIC strategy has a limit, a base and pins of its own", () => {
    const text = (n: number) => `--filter-udp=443 --lua-desync=udplen:increment=${n}`;
    const own = Array.from({ length: 20 }, (_, i) => ({ name: `q-${i}`, text: text(10 + i) }));
    const s = new MockStrategies({ own, files: [], now: () => 1 });
    const read = s.parse(`${text(8)} --new --lua-desync=multisplit:pos=3`).body as any;
    assert.deepStrictEqual(
      [read.free, read.freeQuic, read.found.map((c: any) => c.proto)],
      [44, 1, ["quic", "tcp"]],
    );
    const useless = s.parse("--filter-udp=443 --lua-desync=multisplit:pos=1").body as any;
    assert.deepStrictEqual(
      [useless.found[0].code, useless.found[0].arg],
      ["no_quic", "multisplit"],
    );
    assert.strictEqual(s.add([{ name: "last", text: text(8) }]).status, 201);
    const room = s.add([{ name: "over", text: text(9) }]).body as any;
    assert.deepStrictEqual([room.code, room.arg], ["quic_room", "1"]);
    assert.strictEqual(s.add([{ name: "tls", text: "--lua-desync=multisplit:pos=3" }]).status, 201);
    const groups = [{ name: "G", rules: [{ strategy: { quic: "user:last" } }, {}] }];
    const row = s.rows(groups, true).strategies.find((r) => r.id === "user:last");
    assert.deepStrictEqual([row?.proto, row?.groups], ["quic", ["G"]]);
    s.startCheck({ sites: ["example.com"], text: PASTE, pick: [1, 4] });
    let last = s.pollCheck();
    for (let i = 0; i < 20 && last.state === "running"; i++) last = s.pollCheck();
    assert.deepStrictEqual(
      [last.sites[0].tcp?.state, last.sites[0].quic?.state, last.done === last.total],
      ["open", "silent", true],
    );
    assert.deepStrictEqual(
      last.rows.map((r) => r.proto),
      ["tcp", "quic"],
    );
  });

  it("a row names the groups that pin it, and a pinned one is not removed", () => {
    const s = store();
    s.add([{ name: "one", text: "--lua-desync=multisplit:pos=3" }]);
    const groups = [{ name: "Discord", rules: [{ strategy: { tcp: "user:one" } }] }, { name: "x" }];
    const row = s.rows(groups, true).strategies.find((r) => r.id === "user:one");
    assert.deepStrictEqual(row?.groups, ["Discord"]);
    const no = s.remove("one", groups);
    assert.strictEqual(no.status, 409);
    assert.deepStrictEqual([(no.body as any).code, (no.body as any).arg], ["used", "Discord"]);
    assert.strictEqual(s.remove("one", []).status, 204);
    assert.strictEqual(s.remove("one", []).status, 404);
  });

  it("a used file is neither replaced nor deleted, and without it the row asks for it", () => {
    const s = store();
    assert.strictEqual(s.putFile("my.bin", btoa("abc")).status, 204);
    s.add([
      {
        name: "one",
        text: "--lua-desync=fake:blob=my.bin:tcp_md5 --lua-desync=multisplit:pos=3",
      },
    ]);
    assert.deepStrictEqual(s.listFiles(), {
      files: [{ name: "my.bin", size: 3, at: 1790000000, usedBy: ["one"] }],
    });
    for (const no of [s.putFile("my.bin", btoa("xyz")), s.removeFile("my.bin")]) {
      const { code, arg, usedBy } = no.body as any;
      assert.deepStrictEqual([no.status, code, arg, usedBy], [409, "used", "one", ["one"]]);
    }
    s.loseFile("my.bin");
    const row = s.rows([], true).strategies.find((r) => r.id === "user:one");
    assert.deepStrictEqual([row?.code, row?.arg], ["file", "my.bin"]);
    assert.strictEqual(s.removeFile("my.bin").status, 404);
  });

  it("a file is refused by its name, its size and a shipped name", () => {
    const s = store();
    const code = (r: any) => [r.status, r.body.code];
    assert.deepStrictEqual(code(s.putFile(".x", btoa("a"))), [400, "name"]);
    assert.deepStrictEqual(code(s.putFile("x.bin", "")), [400, "size"]);
    assert.deepStrictEqual(code(s.putFile("x.bin", btoa("a".repeat(8193)))), [400, "size"]);
    assert.deepStrictEqual(code(s.putFile("zero_256", btoa("a"))), [409, "shipped"]);
    assert.strictEqual(s.putFile("x.bin", btoa("a".repeat(8192))).status, 204);
  });

  it("a check goes one step a poll, and a site open without a strategy is not checked further", () => {
    const s = store();
    const started = s.startCheck({
      sites: ["example.com", "rutracker.org"],
      text: PASTE,
      pick: [1, 5],
    });
    assert.deepStrictEqual(started, { status: 202, body: { id: 1 } });
    assert.deepStrictEqual(s.startCheck({ sites: ["a.example"], text: PASTE, pick: [1] }), {
      status: 409,
      body: { error: "a check is running", code: "running", id: 1 },
    });
    const first = s.pollCheck();
    assert.strictEqual(first.state, "running");
    assert.deepStrictEqual(
      first.sites.map((x) => x.tcp!.state),
      ["open", "wait"],
    );
    let last = first;
    let polls = 1;
    while (last.state === "running" && polls++ < 20) last = s.pollCheck();
    assert.strictEqual(last.state, "done");
    assert.deepStrictEqual(
      last.sites.map((x) => [x.host, x.tcp!.state]),
      [
        ["example.com", "open"],
        ["rutracker.org", "closed"],
      ],
    );
    assert.deepStrictEqual(
      last.rows.map((r) => [r.n, r.cells[0].state, r.cells[1]]),
      [
        [1, "wait", { state: "end", opened: 3, tried: 3 }],
        [5, "wait", { state: "end", opened: 0, tried: 1 }],
      ],
    );
    assert.strictEqual(last.done, last.total);
  });

  it("a strategy that opens is tried three times, one try after another", () => {
    const s = store();
    s.startCheck({ sites: ["a.example"], text: PASTE, pick: [1] });
    s.pollCheck();
    const seen = Array.from({ length: 3 }, () => ({ ...s.pollCheck().rows[0].cells[0] }));
    assert.deepStrictEqual(seen, [
      { state: "run", opened: 1, tried: 1 },
      { state: "run", opened: 2, tried: 2 },
      { state: "end", opened: 3, tried: 3 },
    ]);
  });

  it("a check picks only runnable candidates and stops only by its own id", () => {
    const s = store();
    assert.strictEqual(s.startCheck({ sites: ["a.example"], text: PASTE, pick: [2] }).status, 400);
    assert.strictEqual(s.startCheck({ sites: [], text: PASTE, pick: [1] }).status, 400);
    s.startCheck({ sites: ["a.example"], text: PASTE, pick: [1] });
    s.stopCheck(7);
    assert.strictEqual(s.pollCheck().state, "running");
    s.stopCheck(1);
    assert.strictEqual(s.pollCheck().state, "stopped");
  });

  it("a check says what the router could not do, in the router's own words", () => {
    const s = store();
    const refused = (body: object) => {
      const answer = s.startCheck({ text: PASTE, pick: [1], ...body });
      const { code, arg } = answer.body as any;
      return [answer.status, code, arg];
    };
    assert.deepStrictEqual(refused({ sites: ["a..b"] }), [400, "value", "a..b"]);
    assert.deepStrictEqual(refused({ sites: ["a.ru", "A.ru"] }), [400, "value", "A.ru"]);
    assert.deepStrictEqual(refused({ sites: ["a.ru"], pick: [3] }), [
      400,
      "incoming",
      "--in-range",
    ]);
    assert.deepStrictEqual(refused({ sites: ["a.ru"], text: "x" }), [400, "no_tls", ""]);
    s.startCheck({
      sites: ["strict.example", "flaky.example", "silent.example", "nowhere.example"],
      text: PASTE,
      pick: [1],
    });
    let last = s.pollCheck();
    for (let i = 0; i < 20 && last.state === "running"; i++) last = s.pollCheck();
    assert.strictEqual(last.mode, "check");
    assert.deepStrictEqual(
      last.sites.map((x) => [x.tcp!.state, x.tcp!.opened, x.tcp!.tried]),
      [
        ["closed", 0, 3],
        ["closed", 0, 3],
        ["silent", 0, 0],
        ["no_address", 0, 0],
      ],
    );
    assert.deepStrictEqual(
      last.rows[0].cells.map((x) => x.state),
      ["unsent", "noconn", "wait", "wait"],
    );
    assert.strictEqual(last.done, last.total);
  });

  it("a check tells a silent DNS, a tunnel that changed under it and a router without DoH", () => {
    const s = store();
    s.startCheck({ sites: ["nodns.example", "uplink.example"], text: PASTE, pick: [1] });
    let last = s.pollCheck();
    for (let i = 0; i < 20 && last.state === "running"; i++) last = s.pollCheck();
    assert.strictEqual(last.state, "uplink_changed");
    assert.deepStrictEqual(
      last.sites.map((x) => [x.tcp!.state, x.tcp!.tried]),
      [
        ["no_dns", 0],
        ["closed", 3],
      ],
    );
    assert.deepStrictEqual(last.rows[0].cells[1], { state: "run", opened: 1, tried: 1 });
    const refused = s.startCheck({ sites: ["nodoh.example"], text: PASTE, pick: [1] });
    assert.deepStrictEqual([refused.status, (refused.body as any).code], [503, "no_doh"]);
    assert.strictEqual(s.startCheck({ sites: ["nodoh.example"], find: "quick" }).status, 503);
    const early = s.startCheck({ sites: ["noroute.example"], find: "quick" });
    const { code, arg } = early.body as any;
    assert.deepStrictEqual([early.status, code, arg], [503, "no_uplink", "tunvless1"]);
  });

  const searched = (s: MockStrategies, host: string, find: string) => {
    assert.strictEqual(s.startCheck({ sites: [host], find }).status, 202);
    let last = s.pollCheck();
    for (let i = 0; i < 60 && last.state === "running"; i++) last = s.pollCheck();
    return last;
  };

  it("a search takes one site and one of three sets, and excludes a check", () => {
    const s = store();
    assert.strictEqual(s.startCheck({ sites: ["a.ru", "b.ru"], find: "quick" }).status, 400);
    assert.strictEqual(s.startCheck({ sites: ["a.ru"], find: "most" }).status, 400);
    assert.deepStrictEqual(s.finds(), { id: 0, site: "", set: "", found: [] });
    assert.strictEqual(s.pollCheck().mode, "check");
    const { id } = s.startCheck({ sites: ["a.ru"], find: "quick" }).body as any;
    const busy = s.startCheck({ sites: ["a.ru"], text: PASTE, pick: [1] });
    assert.deepStrictEqual([busy.status, (busy.body as any).id], [409, id]);
    const first = s.pollCheck();
    assert.deepStrictEqual([first.mode, first.done, first.total], ["find", 0, 0]);
    s.stopCheck(id);
    assert.strictEqual(s.pollCheck().state, "stopped");
  });

  it("finds come while the search goes on and stay after it, until the next search", () => {
    const s = store();
    s.startCheck({ sites: ["a.ru"], find: "quick" });
    const counts = new Set<number>();
    for (let now = s.pollCheck(); now.state === "running"; now = s.pollCheck()) {
      counts.add(s.finds().found.length);
      assert.strictEqual(now.found, s.finds().found.length);
      assert.strictEqual(now.id, s.finds().id);
      assert.strictEqual(now.end, undefined);
    }
    assert.ok(counts.has(0) && counts.size > 2, [...counts].join());
    const { site, set, found } = s.finds();
    assert.deepStrictEqual([site, set], ["a.ru", "quick"]);
    assert.ok(found.some((f) => f.same?.startsWith("golden:")));
    assert.ok(found.some((f, i) => found.findIndex((x) => x.family === f.family) < i));
    assert.strictEqual(new Set(found.map((f) => f.text)).size, found.length);
    const names = found.filter((f) => !f.same).map((f) => f.name);
    assert.strictEqual(new Set(names).size, names.length);
    assert.ok(found.every((f) => (f.name === "") === (f.same !== undefined)));
    const fresh = found.find((f) => !f.same)!;
    assert.strictEqual(s.add([{ name: "mine", text: fresh.text }]).status, 201);
    assert.strictEqual(s.finds().found.find((f) => f.text === fresh.text)?.same, "user:mine");
    s.startCheck({ sites: ["a.ru"], text: PASTE, pick: [1] });
    assert.strictEqual(s.finds().found.length, found.length);
    assert.notStrictEqual(s.finds().id, s.pollCheck().id);
    assert.strictEqual(s.pollCheck().found, undefined);
    s.stopCheck(s.pollCheck().id);
    s.startCheck({ sites: ["b.ru"], find: "full" });
    const next = s.pollCheck();
    assert.deepStrictEqual(s.finds(), { id: next.id, site: "b.ru", set: "full", found: [] });
    assert.strictEqual(next.found, 0);
  });

  it("a search has each of its ends", () => {
    const s = store();
    const end = (host: string, find: string) => {
      const last = searched(s, host, find);
      return [last.state, last.end, last.sites[0].tcp!.state, s.finds().found.length > 0];
    };
    assert.deepStrictEqual(end("a.ru", "quick"), ["done", "none", "closed", true]);
    assert.deepStrictEqual(end("a.ru", "full"), ["done", "enough", "closed", true]);
    const families = new Set(
      s
        .finds()
        .found.filter((f) => !f.same)
        .map((f) => f.family),
    );
    assert.strictEqual(families.size, 10);
    assert.deepStrictEqual(end("none.example", "quick"), ["done", "none", "closed", false]);
    assert.deepStrictEqual(end("none.example", "full"), ["done", "enough", "closed", true]);
    assert.deepStrictEqual(end("turned.example", "quick"), ["done", "turned", "closed", true]);
    assert.deepStrictEqual(end("unsent.example", "quick"), ["done", "unsent", "closed", true]);
    assert.deepStrictEqual(end("silent.example", "quick"), ["done", "silent", "silent", false]);
    assert.deepStrictEqual(end("example.com", "quick"), ["done", "none", "open", false]);
    assert.deepStrictEqual(end("nowhere.example", "quick"), ["done", "none", "no_address", false]);
    assert.deepStrictEqual(end("nodns.example", "quick"), ["done", "none", "no_dns", false]);
    const [state, , , finds] = end("uplink.example", "quick");
    assert.deepStrictEqual([state, finds], ["uplink_changed", true]);
  });

  const tunnels = () => [
    { id: "vless", enable: true },
    { id: "off", enable: false, desync: true },
    { id: "dsy1", enable: true, desync: true },
    { id: "dsy2", enable: true, desync: true },
  ];
  const routed = () => new MockStrategies({ own: [], files: [], now: () => 1790000000, tunnels });

  it("a QUIC search plays its own set, and its finds can be saved for QUIC", () => {
    const s = store();
    const last = searched(s, "a.ru", "quic");
    assert.deepStrictEqual([last.state, last.end, last.total], ["done", "none", 105]);
    assert.deepStrictEqual(Object.keys(last.sites[0]), ["host", "quic"]);
    const { set, found } = s.finds();
    assert.strictEqual(set, "quic");
    assert.ok(found.length >= 9);
    const [first] = found;
    assert.strictEqual(s.add([{ name: "mine", text: first.text }]).status, 201);
    assert.strictEqual(s.rows([], true).strategies.at(-1)!.proto, "quic");
  });

  it("a site without HTTP/3 stays silent over QUIC and opens over HTTPS", () => {
    const s = store();
    const over = searched(s, "tcponly.example", "quic");
    assert.deepStrictEqual([over.end, over.sites[0].quic!.state], ["silent", "silent"]);
    const next = searched(s, "tcponly.example", "quick");
    assert.deepStrictEqual([next.end, next.sites[0].tcp!.state], ["none", "closed"]);
    assert.ok(s.finds().found.length > 0);
    const none = searched(s, "none.example", "quic");
    assert.deepStrictEqual([none.end, none.sites[0].quic!.state], ["none", "closed"]);
    assert.strictEqual(s.finds().found.length, 0);
  });

  it("one find of a quick search makes the site answer in small pieces", () => {
    const s = store();
    searched(s, "a.ru", "quick");
    const slow = s.finds().found.filter((f) => f.parts.some(({ kind }) => kind === "window"));
    assert.deepStrictEqual(
      slow.map((f) => [f.opened, f.same]),
      [[3, undefined]],
    );
  });

  it("the tunnel is the one asked for or the first enabled desync one, and is told", () => {
    const s = routed();
    assert.strictEqual("tunnel" in s.pollCheck(), false);
    assert.strictEqual("tunnel" in s.finds(), false);
    searched(s, "a.ru", "quick");
    assert.deepStrictEqual([s.pollCheck().tunnel, s.finds().tunnel], ["dsy1", "dsy1"]);
    s.startCheck({ sites: ["a.ru"], find: "quic", tunnel: "dsy2" });
    assert.deepStrictEqual([s.pollCheck().tunnel, s.finds().tunnel], ["dsy2", "dsy2"]);
    s.stopCheck(s.pollCheck().id);
    s.startCheck({ sites: ["a.ru"], text: PASTE, pick: [1], tunnel: "dsy1" });
    assert.deepStrictEqual([s.pollCheck().tunnel, s.finds().tunnel], ["dsy1", "dsy2"]);
  });

  it("a tunnel that cannot search is refused and nothing runs", () => {
    const s = routed();
    for (const tunnel of ["gone", "off", "vless", "", null, 3]) {
      const { status, body } = s.startCheck({ sites: ["a.ru"], find: "quick", tunnel });
      const { code, arg } = body as any;
      assert.deepStrictEqual([status, code, arg], [400, "value", "tunnel"], String(tunnel));
    }
    assert.strictEqual(s.pollCheck().state, "idle");
  });

  it("the built-in QUIC strategies are the 25 of the engine, each told in words", () => {
    const s = store();
    const quic = s.rows([], true).strategies.filter((r) => r.kind === "quic");
    assert.deepStrictEqual(
      quic.map((r) => [r.id, r.text]),
      Array.from({ length: 25 }, (_, i) => [`quic:${i + 1}`, ""]),
    );
    assert.deepStrictEqual(
      quic.map((r) => describeParts(r.parts, tr, "ru")),
      [
        "мусорный пакет перед первым",
        "по 2 мусорных пакета перед каждым из первых 2",
        "по 3 мусорных пакета перед каждым из первых 3",
        "по 4 мусорных пакета перед каждым из первых 4",
        "6 мусорных пакетов перед первым",
        "мусорный пакет перед первым, мусор доходит до сайта",
        "2 мусорных пакета перед первым, мусор доходит до сайта",
        "поддельное приветствие www.google.com",
        "поддельное приветствие www.google.com, 2 раза",
        "поддельное приветствие www.google.com, 4 раза",
        "пакет длиннее на 64 байта",
        "пакет длиннее на 256 байт",
        "разрез после первой буквы домена",
        "разрез в домене сайта",
        "разрез после первой буквы домена и перед последней",
        "куски в обратном порядке",
        "кусок с доменом сайта последним",
        "разрез после первой буквы домена, куски в обратном порядке",
        "разрез в домене сайта, кусок с доменом сайта последним",
        "по 2 мусорных пакета перед каждым из первых 2, разрез после первой буквы домена",
        "по 2 мусорных пакета перед каждым из первых 2, пакет длиннее на 256 байт",
        "по 4 мусорных пакета перед каждым из первых 4, разрез в домене сайта",
        "поддельное приветствие www.google.com, 2 раза, разрез после первой буквы домена",
        "поддельное приветствие www.google.com, 2 раза, куски в обратном порядке",
        "поддельное приветствие, 6 раз",
      ],
    );
  });
});

describe("the mock's order of own strategies", () => {
  const TEXT = "--lua-desync=multisplit:pos=1,midsld";
  const ordered = () =>
    new MockStrategies({
      own: ["a", "b", "c"].map((name) => ({ name, text: TEXT })),
      files: [],
      now: () => 1790000000,
    });

  it("answers no order until one is saved, then the saved one complete", () => {
    const s = ordered();
    assert.strictEqual("order" in s.rows([], true), false);
    assert.strictEqual(s.putOrder({ above: ["b"], below: ["a"] }).status, 204);
    assert.deepStrictEqual(s.rows([], true).order, { above: ["c", "b"], below: ["a"] });
  });

  it("refuses a bad, a repeated and an unknown name and keeps the order it had", () => {
    const s = ordered();
    s.putOrder({ above: ["a"], below: ["b"] });
    const refused = [
      s.putOrder({ above: ["Bad Name"], below: [] }),
      s.putOrder({ above: ["a"], below: ["a"] }),
      s.putOrder({ above: ["nobody"], below: [] }),
      s.putOrder({ above: "a", below: [] }),
    ];
    assert.deepStrictEqual(
      refused.map(({ status, body }: any) => [status, body.code, body.arg]),
      [
        [400, "name", "Bad Name"],
        [400, "twice", "a"],
        [400, "unknown", "nobody"],
        [400, "value", "order"],
      ],
    );
    assert.deepStrictEqual(s.rows([], true).order, { above: ["c", "a"], below: ["b"] });
  });

  it("puts a new strategy first above, drops a deleted one, and both lists empty mean automatic", () => {
    const s = ordered();
    s.putOrder({ above: ["c", "a"], below: ["b"] });
    s.add([{ name: "d", text: "--lua-desync=multidisorder:pos=2" }]);
    assert.deepStrictEqual(s.rows([], true).order, { above: ["d", "c", "a"], below: ["b"] });
    s.remove("b", []);
    assert.deepStrictEqual(s.rows([], true).order, { above: ["d", "c", "a"], below: [] });
    s.putOrder({ above: [], below: [] });
    assert.strictEqual("order" in s.rows([], true), false);
  });

  it("deleting the last named strategy leaves no order", () => {
    const s = ordered();
    s.putOrder({ above: [], below: ["b"] });
    s.remove("b", []);
    assert.strictEqual("order" in s.rows([], true), false);
  });
});
