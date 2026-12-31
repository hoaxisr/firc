import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import {
  collect,
  connKey,
  failureText,
  fold,
  isPick,
  keepOrder,
  layoutDiagram,
  matchesConn,
  measure,
  oncePerId,
  pauseTraffic,
  picked,
  rates,
  ruleQuery,
  ruleView,
  siteOf,
  sortRows,
  toRows,
  type Conn,
  type Rate,
} from "../../src/modules/logs/connections";

const t = (s: string) => s;

const conn = (id: number, extra: Partial<Conn> = {}): Conn => ({
  id,
  proto: "tcp",
  family: 4,
  client: "192.168.1.10",
  port: 50000 + id,
  dstPort: 443,
  real: "1.1.1.1",
  ...extra,
});

const VIDEO = { id: "0000000b", name: "video" };

const speeds = (pairs: [Conn, Rate][]) => new Map(pairs.map(([c, r]) => [connKey(c), r]));

describe("rates", () => {
  const at = (a: Conn[], b: Conn[], seconds = 2) => rates(a, b, seconds).get(connKey(b[0]));

  it("divides each counter's growth by the seconds between the answers", () => {
    assert.deepStrictEqual(
      at([conn(1, { down: 1000, up: 100 })], [conn(1, { down: 5000, up: 300 })]),
      {
        down: 2000,
        up: 100,
      },
    );
  });

  it("gives no speed on the first answer", () => {
    assert.deepStrictEqual(rates(null, [conn(1, { down: 5000 })], 2).get(connKey(conn(1))), {
      down: null,
      up: null,
    });
  });

  it("gives no speed for a counter that went back", () => {
    assert.deepStrictEqual(
      at([conn(1, { down: 9000, up: 100 })], [conn(1, { down: 10, up: 400 })]),
      {
        down: null,
        up: 150,
      },
    );
  });

  it("gives no speed for a counter the router does not count", () => {
    assert.deepStrictEqual(at([conn(1, { down: 1000 })], [conn(1, { down: 3000 })]), {
      down: 1000,
      up: null,
    });
  });

  it("keeps the speed while the real address arrives for a fake", () => {
    const r = at(
      [conn(1, { fake: "198.18.0.1", real: undefined, down: 0 })],
      [conn(1, { fake: "198.18.0.1", real: "1.2.3.4", down: 4000 })],
    );
    assert.strictEqual(r?.down, 2000);
  });
});

describe("connKey", () => {
  it("makes an id the table gave to another connection another row, with no speed", () => {
    const before = conn(1, { down: 1000 });
    const after = conn(1, { port: 61000, down: 5000 });
    assert.notStrictEqual(connKey(before), connKey(after));
    assert.deepStrictEqual(rates([before], [after], 2).get(connKey(after)), {
      down: null,
      up: null,
    });
  });
});

describe("measure", () => {
  const res = (at: number, down: number) => ({ at, connections: [conn(1, { down })] });

  it("takes the seconds between two answers from the dump times", () => {
    const first = measure(null, res(10_000, 1000));
    const second = measure(first, res(14_000, 9000));
    assert.deepStrictEqual(second.speed.get(connKey(conn(1))), { down: 2000, up: null });
  });

  it("keeps the speeds and the sample of a repeated answer", () => {
    const first = measure(null, res(10_000, 1000));
    const second = measure(first, res(12_000, 5000));
    assert.strictEqual(measure(second, res(12_000, 5000)), second);
    const third = measure(measure(second, res(12_000, 5000)), res(14_000, 9000));
    assert.deepStrictEqual(third.speed.get(connKey(conn(1))), { down: 2000, up: null });
  });
});

describe("siteOf", () => {
  it("puts subdomains under the registered domain", () => {
    assert.strictEqual(siteOf("rr3---sn-4g5e6nz7.googlevideo.com"), "googlevideo.com");
    assert.strictEqual(siteOf("googlevideo.com"), "googlevideo.com");
  });

  it("keeps a third label only under a known second level of a country", () => {
    assert.strictEqual(siteOf("news.bbc.co.uk"), "bbc.co.uk");
    assert.strictEqual(siteOf("www.example.com.ru"), "example.com.ru");
    assert.strictEqual(siteOf("mc.ya.ru"), "ya.ru");
    assert.strictEqual(siteOf("st.ok.ru"), "ok.ru");
    assert.strictEqual(siteOf("web.t.me"), "t.me");
  });

  it("leaves an address whole", () => {
    assert.strictEqual(siteOf("10.20.30.40"), "10.20.30.40");
    assert.strictEqual(siteOf("2001:db8::1"), "2001:db8::1");
  });
});

describe("toRows", () => {
  const names = new Map([["192.168.1.10", "Laptop"]]);
  const macs = new Map([["aa:00:00:00:00:09", "TV"]]);
  const way = (extra: Partial<Conn>) => toRows([conn(1, extra)], new Map(), names, macs, t)[0];

  it("names the way out by the node, the strategy, the fallback or the interface", () => {
    const tun = { group: VIDEO, interface: "tun0" };
    assert.strictEqual(
      way({ ...tun, tunnel: { id: "t1", node: { key: "k1", name: "Frankfurt 1" } } }).way,
      "Frankfurt 1",
    );
    assert.strictEqual(way({ ...tun, tunnel: { id: "t1", node: { key: "k1" } } }).way, "k1");
    const played = (strategy: string) => way({ ...tun, tunnel: { id: "t1", strategy } }).way;
    assert.strictEqual(played("golden:7"), "Golden #7");
    assert.strictEqual(played("user:mine"), "mine");
    assert.strictEqual(played("none"), "Without a strategy");
    assert.strictEqual(way({ ...tun, tunnel: { id: "t1", fallback: true } }).way, "Fallback");
    assert.strictEqual(way({ ...tun, tunnel: { id: "t1" } }).way, "tun0");
    assert.strictEqual(way({ group: VIDEO, interface: "nwg0" }).way, "nwg0");
    assert.strictEqual(way({}).way, "usual route");
    assert.strictEqual(way({ fake: "198.18.0.9" }).way, "its group is gone");
  });

  it("calls an interface by the name it has in the rules, and finds it by both", () => {
    const ifaces = new Map([
      ["nwg1", "AmneziaWG NL"],
      ["tunvless0", "Germany"],
    ]);
    const row = (extra: Partial<Conn>) =>
      toRows([conn(1, { group: VIDEO, ...extra })], new Map(), names, macs, t, ifaces)[0];
    const plain = row({ interface: "nwg1" });
    assert.deepStrictEqual([plain.way, plain.wayKey], ["AmneziaWG NL", "i:nwg1"]);
    assert.ok(matchesConn(plain, "amnezia"));
    assert.ok(matchesConn(plain, "nwg1"));
    const node = { id: "t1", node: { key: "k1", name: "Frankfurt 1" } };
    const tunnel = row({ interface: "tunvless0", tunnel: node });
    assert.deepStrictEqual([tunnel.way, tunnel.iface], ["Frankfurt 1", "Germany"]);
    assert.strictEqual(row({ interface: "nwg7" }).way, "nwg7");
  });

  it("takes the name, else the real address, else the fake", () => {
    assert.strictEqual(way({ name: "a.example" }).domain, "a.example");
    assert.strictEqual(way({}).domain, "1.1.1.1");
    assert.strictEqual(way({ fake: "198.18.0.9" }).domain, "1.1.1.1");
    assert.strictEqual(way({ real: undefined, fake: "198.18.0.9" }).domain, "198.18.0.9");
  });

  it("names the device by its address, else by its MAC, else shows the address", () => {
    assert.strictEqual(way({}).device, "Laptop");
    assert.strictEqual(way({ client: "192.168.1.77", mac: "AA:00:00:00:00:09" }).device, "TV");
    assert.strictEqual(way({ client: "192.168.1.77" }).device, "192.168.1.77");
  });
});

describe("fold", () => {
  const rows = toRows(
    [
      conn(1, { name: "a.googlevideo.com", down: 100, up: 10 }),
      conn(2, { name: "b.googlevideo.com", down: 50, up: 5, client: "fd00::10", mac: "aa:1" }),
      conn(3, { name: "ya.ru", down: 7 }),
      conn(4, { name: "time.example.org" }),
    ],
    speeds([
      [conn(1), { down: 1000, up: null }],
      [conn(2, { client: "fd00::10" }), { down: 500, up: null }],
      [conn(3), { down: null, up: null }],
    ]),
    new Map(),
    new Map(),
    t,
  );

  it("sums the bytes, the speeds and the count of a domain with its subdomains", () => {
    const folds = fold(rows, "domain");
    const gv = folds.find((f) => f.key === "googlevideo.com");
    assert.deepStrictEqual(
      gv && {
        n: gv.rows.length,
        down: gv.down,
        up: gv.up,
        rateDown: gv.rateDown,
        rateUp: gv.rateUp,
      },
      { n: 2, down: 150, up: 15, rateDown: 1500, rateUp: null },
    );
    assert.strictEqual(folds.find((f) => f.key === "ya.ru")?.rows.length, 1);
    const unknown = folds.find((f) => f.key === "example.org");
    assert.deepStrictEqual([unknown?.down, unknown?.up], [null, null]);
  });

  it("folds one device by its MAC across its addresses", () => {
    const two = toRows(
      [conn(1, { mac: "aa:1" }), conn(2, { mac: "AA:1", client: "fd00::10" })],
      new Map(),
      new Map(),
      new Map(),
      t,
    );
    assert.deepStrictEqual(
      fold(two, "device").map((f) => f.rows.length),
      [2],
    );
  });
});

describe("matchesConn", () => {
  const [row] = toRows(
    [
      conn(1, {
        name: "media.discordapp.net",
        fake: "198.18.0.4",
        group: { id: "g1", name: "Discord" },
        interface: "tun0",
        tunnel: { id: "t1", node: { key: "k", name: "Amsterdam" } },
      }),
    ],
    new Map(),
    new Map([["192.168.1.10", "Laptop"]]),
    new Map(),
    t,
  );

  it("finds a row by its domain, device, address, group or node", () => {
    for (const q of [
      "discordapp",
      "laptop",
      "192.168.1.10",
      "198.18.0.4",
      "1.1.1.1",
      "discord",
      "amster",
    ])
      assert.ok(matchesConn(row, q), q);
    assert.ok(!matchesConn(row, "youtube"));
  });
});

describe("sortRows", () => {
  const rows = toRows(
    [conn(1, { down: 900 }), conn(2, { down: 10 }), conn(3, { down: 500 }), conn(4, { down: 1 })],
    speeds([
      [conn(1), { down: null, up: null }],
      [conn(2), { down: 300, up: null }],
      [conn(3), { down: 100, up: 5 }],
      [conn(4), { down: 0, up: 0 }],
    ]),
    new Map(),
    new Map(),
    t,
  );

  it("puts the fastest first and rows without speed after the still ones", () => {
    assert.deepStrictEqual(
      sortRows(rows, "speed").map((r) => r.c.id),
      [2, 3, 4, 1],
    );
  });

  it("puts the most bytes first", () => {
    assert.deepStrictEqual(
      sortRows(rows, "bytes").map((r) => r.c.id),
      [1, 3, 2, 4],
    );
  });
});

describe("oncePerId", () => {
  it("keeps the first of two connections with one id", () => {
    const kept = oncePerId([conn(1, { name: "a" }), conn(1, { name: "b", port: 7 }), conn(2)]);
    assert.deepStrictEqual(
      kept.map((c) => [c.id, c.name]),
      [
        [1, "a"],
        [2, undefined],
      ],
    );
  });
});

describe("collect", () => {
  const MIN = 60_000;
  const answers = (...list: [number, Conn[], boolean?][]) =>
    list.reduce<ReturnType<typeof collect> | null>(
      (p, [at, connections, whole = true]) => collect(p, { at, connections }, whole),
      null,
    )!;
  const total = (tr: ReturnType<typeof collect>, c: Conn) => tr.sums.get(connKey(c));

  it("adds up what each connection moved between the answers", () => {
    const tr = answers(
      [1000, [conn(1, { down: 500, up: 50 })]],
      [3000, [conn(1, { down: 700, up: 60 })]],
      [6000, [conn(1, { down: 1500, up: 60 })]],
    );
    assert.deepStrictEqual(total(tr, conn(1)), { down: 1000, up: 10 });
    assert.strictEqual(tr.seconds, 5);
  });

  it("keeps what a connection moved after it is closed", () => {
    const tr = answers(
      [1000, [conn(1, { down: 500 })]],
      [3000, [conn(1, { down: 900 })]],
      [5000, []],
    );
    assert.deepStrictEqual(total(tr, conn(1)), { down: 400, up: 0 });
    assert.deepStrictEqual(
      tr.conns.map((c) => c.id),
      [1],
    );
  });

  it("counts a new connection from its first byte only between two whole answers", () => {
    const fresh = conn(2, { down: 300, up: 30 });
    assert.deepStrictEqual(total(answers([1000, []], [3000, [fresh]]), fresh), {
      down: 300,
      up: 30,
    });
    assert.strictEqual(total(answers([1000, [], false], [3000, [fresh]]), fresh), undefined);
    assert.strictEqual(total(answers([1000, []], [3000, [fresh], false]), fresh), undefined);
    assert.strictEqual(total(answers([1000, [fresh]]), fresh), undefined);
  });

  it("forgets what is older than five minutes", () => {
    const old = answers(
      [0, [conn(1, { down: 0 }), conn(2, { down: 0 })]],
      [2000, [conn(1, { down: 100 }), conn(2, { down: 0 })]],
      [4000, [conn(1, { down: 100 }), conn(2, { down: 70 })]],
    );
    const kept = collect(old, { at: 2000 + 5 * MIN, connections: [] }, true);
    assert.deepStrictEqual(total(kept, conn(1)), undefined);
    assert.deepStrictEqual(total(kept, conn(2)), { down: 70, up: 0 });
    assert.deepStrictEqual(
      kept.conns.map((c) => c.id),
      [2],
    );
    assert.strictEqual(kept.seconds, 300);
  });

  it("does not count the time and the bytes of a pause", () => {
    const before = answers([1000, [conn(1, { down: 0 })]], [3000, [conn(1, { down: 10 })]]);
    const back = collect(
      pauseTraffic(before),
      { at: 63_000, connections: [conn(1, { down: 9000 })] },
      true,
    );
    const next = collect(back, { at: 65_000, connections: [conn(1, { down: 9005 })] }, true);
    assert.deepStrictEqual(total(next, conn(1)), { down: 15, up: 0 });
    assert.strictEqual(next.seconds, 4);
  });

  it("leaves a repeated answer alone and starts over when the router's clock went back", () => {
    const tr = answers([1000, [conn(1, { down: 0 })]], [3000, [conn(1, { down: 10 })]]);
    assert.strictEqual(collect(tr, { at: 3000, connections: [] }, true), tr);
    const over = collect(tr, { at: 500, connections: [conn(1, { down: 80 })] }, true);
    assert.deepStrictEqual([over.conns.length, over.seconds], [0, 0]);
  });

  it("remembers the node when an answer comes without it", () => {
    const tunnel = { id: "t", node: { key: "s:de", name: "Germany" } };
    const tr = answers(
      [1000, [conn(1, { down: 0, tunnel })]],
      [3000, [conn(1, { down: 5, tunnel })]],
      [5000, [conn(1, { down: 9, tunnel: { id: "t" } })]],
    );
    assert.deepStrictEqual(tr.conns[0].tunnel, tunnel);
  });
});

describe("keepOrder", () => {
  it("keeps the shown order, drops gone rows and adds new ones at the end", () => {
    const next = [{ k: "c" }, { k: "a" }, { k: "d" }];
    assert.deepStrictEqual(
      keepOrder(["a", "b", "c"], next, (x) => x.k).map((x) => x.k),
      ["a", "c", "d"],
    );
  });
});

describe("layoutDiagram", () => {
  const mk = (id: number, dev: string, group: string, node: string, rate: number) => ({
    c: conn(id, {
      client: dev,
      group: { id: group, name: group },
      interface: "tun0",
      tunnel: { id: "t", node: { key: node, name: node } },
    }),
    rate: { down: rate, up: null },
  });
  const build = (items: ReturnType<typeof mk>[]) =>
    toRows(
      items.map((i) => i.c),
      speeds(items.map((i) => [i.c, i.rate])),
      new Map(),
      new Map(),
      t,
    );

  it("folds the slowest nodes of a column past the limit into one", () => {
    const rows = build([1, 2, 3, 4, 5].map((i) => mk(i, `10.0.0.${i}`, "g", "n", i * 100)));
    const devices = layoutDiagram(rows, 3, 200, 10).nodes.filter((n) => n.col === 0);
    assert.deepStrictEqual(
      devices.map((n) => [n.label, n.more, n.value]),
      [
        ["10.0.0.5", 0, 500],
        ["10.0.0.4", 0, 400],
        ["", 3, 600],
      ],
    );
    assert.deepStrictEqual(devices[2].keys.sort(), ["10.0.0.1", "10.0.0.2", "10.0.0.3"]);
  });

  it("makes a node's height its share of the speed and stacks its lines inside it", () => {
    const rows = build([mk(1, "10.0.0.1", "a", "n1", 300), mk(2, "10.0.0.1", "b", "n2", 100)]);
    const { nodes, links } = layoutDiagram(rows, 6, 110, 10);
    const dev = nodes.find((n) => n.col === 0)!;
    const ga = nodes.find((n) => n.col === 1 && n.label === "a")!;
    const gb = nodes.find((n) => n.col === 1 && n.label === "b")!;
    assert.deepStrictEqual([dev.y, dev.h, ga.y, ga.h, gb.y, gb.h], [0, 100, 0, 75, 85, 25]);
    const out = links.filter((l) => l.from === dev);
    assert.deepStrictEqual(
      out.map((l) => [l.y1, l.w, l.y2]),
      [
        [0, 75, 0],
        [75, 25, 85],
      ],
    );
  });

  it("keys a node and a line by their column and keys", () => {
    const rows = build([
      mk(1, "10.0.0.1", "a", "n1", 300),
      mk(2, "10.0.0.2", "a", "n1", 100),
      mk(3, "10.0.0.3", "a", "n1", 50),
    ]);
    const { nodes, links } = layoutDiagram(rows, 2, 110, 10);
    assert.deepStrictEqual(
      nodes.map((n) => n.id),
      ["0:10.0.0.1", "0:more:10.0.0.2,10.0.0.3", "1:a", "2:n:t:n1"],
    );
    assert.deepStrictEqual(
      links.map((l) => l.id),
      ["0:10.0.0.1>1:a", "0:more:10.0.0.2,10.0.0.3>1:a", "1:a>2:n:t:n1"],
    );
  });

  it("names a node's address or tunnel for telling equal names apart", () => {
    const rows = build([mk(1, "10.0.0.1", "a", "n1", 300)]);
    assert.deepStrictEqual(
      layoutDiagram(rows, 6, 110, 10).nodes.map((n) => n.detail),
      ["10.0.0.1", "a", "t"],
    );
  });

  it("moves a node up only when it is a quarter ahead", () => {
    const at = (a: number, b: number) =>
      build([mk(1, "10.0.0.1", "g", "n", a), mk(2, "10.0.0.2", "g", "n", b)]);
    const devices = (rows: ReturnType<typeof build>, before: string[]) =>
      layoutDiagram(rows, 6, 110, 10, before)
        .nodes.filter((n) => n.col === 0)
        .map((n) => n.label);
    const before = ["0:10.0.0.1", "0:10.0.0.2"];
    assert.deepStrictEqual(devices(at(100, 124), before), ["10.0.0.1", "10.0.0.2"]);
    assert.deepStrictEqual(devices(at(100, 126), before), ["10.0.0.2", "10.0.0.1"]);
    assert.deepStrictEqual(devices(at(100, 101), []), ["10.0.0.2", "10.0.0.1"]);
    assert.deepStrictEqual(devices(at(100, 101), ["0:10.0.0.1"]), ["10.0.0.2", "10.0.0.1"]);
  });

  it("draws nothing for rows without speed", () => {
    const rows = build([mk(1, "10.0.0.1", "a", "n1", 0)]);
    assert.deepStrictEqual(layoutDiagram(rows, 6, 100, 10), { nodes: [], links: [] });
  });
});

describe("picked", () => {
  const rows = toRows(
    [
      conn(1, { client: "10.0.0.1", group: VIDEO, interface: "tun0" }),
      conn(2, { client: "10.0.0.1", group: { id: "g2", name: "x" }, interface: "tun0" }),
      conn(3, { client: "10.0.0.2", group: VIDEO, interface: "tun0" }),
    ],
    new Map(),
    new Map(),
    new Map(),
    t,
  );

  it("keeps only the rows a line joins, on both of its ends", () => {
    const pick = {
      cols: [0, 1] as [number, number],
      keys: [["10.0.0.1"], [VIDEO.id]] as [string[], string[]],
    };
    assert.deepStrictEqual(
      rows.filter((r) => picked(r, pick)).map((r) => r.c.id),
      [1],
    );
  });

  it("knows its line whatever the order of the keys", () => {
    const from = { col: 0, keys: ["b", "a"] } as never;
    const to = { col: 1, keys: ["g"] } as never;
    const line = { from, to } as never;
    const pick = {
      cols: [0, 1] as [number, number],
      keys: [["a", "b"], ["g"]] as [string[], string[]],
    };
    assert.ok(isPick(line, pick));
    assert.ok(!isPick(line, { ...pick, keys: [["a"], ["g"]] }));
    assert.ok(!isPick(line, { ...pick, keys: [["a", "a"], ["g"]] }));
    assert.ok(!isPick(line, null));
  });
});

describe("failureText", () => {
  it("tells each refusal of the daemon by its code", () => {
    const table: [string, string][] = [
      ["conntrack-denied", "The router did not let firc read its connections."],
      ["conntrack-timeout", "The router did not give its connections in time."],
      ["conntrack-overflow", "The router has too many connections for firc to read."],
      ["conntrack-failed", "firc could not read the router's connections."],
      ["unreachable", "firc does not answer."],
      ["http-500", "firc could not show the connections."],
    ];
    for (const [code, text] of table) assert.strictEqual(failureText(code, t), text, code);
  });
});

describe("ruleQuery", () => {
  it("asks for the rule of a named row in a group, the name sent whole", () => {
    assert.strictEqual(
      ruleQuery(conn(1, { name: "a b&c.example", group: VIDEO, interface: "tun0" })),
      "/system/connections/rule?group=0000000b&name=a+b%26c.example",
    );
  });

  it("asks nothing for a row without a group or a name", () => {
    assert.strictEqual(ruleQuery(conn(1, { name: "ya.ru" })), null);
    assert.strictEqual(ruleQuery(conn(1, { group: VIDEO, interface: "tun0" })), null);
  });
});

describe("ruleView", () => {
  const lists = [{ id: "1a2b3c4d", url: "https://example.org/lists/video.lst?x=1" }];

  it("names the type as the rules editor does and the list by its file", () => {
    assert.deepStrictEqual(
      ruleView({ rule: "googlevideo.com", type: "namespace", list: "1a2b3c4d" }, lists),
      {
        rule: "googlevideo.com",
        type: "Namespace",
        list: "video.lst",
      },
    );
  });

  it("leaves a hand rule without a list and an unknown list by its id", () => {
    assert.strictEqual(ruleView({ rule: "ya.ru", type: "domain" }, lists).list, null);
    assert.strictEqual(
      ruleView({ rule: "ya.ru", type: "domain", list: "ffffffff" }, lists).list,
      "ffffffff",
    );
  });
});
