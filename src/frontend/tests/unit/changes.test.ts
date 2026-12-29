import assert from "node:assert";
import { afterEach, beforeEach, describe, it } from "jsr:@std/testing@1.0.19/bdd";

import { Changes, OPEN_MS, RETRY_MS, SILENT_MS } from "../../src/utils/changes";
import { Clock, realClear, realTimeout, settle } from "../mocks/clock";

const realNow = Date.now;
const encoder = new TextEncoder();

class Line {
  #controller!: ReadableStreamDefaultController<Uint8Array>;
  response = new Response(
    new ReadableStream<Uint8Array>({ start: (c) => void (this.#controller = c) }),
  );
  constructor(public signal: AbortSignal) {}
  send(text: string) {
    this.#controller.enqueue(encoder.encode(text));
    return settle();
  }
  changed(...parts: string[]) {
    return this.send(`data: ${JSON.stringify({ changed: parts })}\n\n`);
  }
  end() {
    this.#controller.close();
    return settle();
  }
}

describe("the change stream", () => {
  let clock: Clock;
  let lines: Line[];
  let refused: boolean;
  let changes: Changes;

  beforeEach(() => {
    clock = new Clock();
    Date.now = () => clock.now;
    lines = [];
    refused = false;
    changes = new Changes(async (signal) => {
      if (refused) throw new Error("503");
      const line = new Line(signal);
      lines.push(line);
      return line.response;
    });
  });

  afterEach(async () => {
    changes.stop();
    await settle();
    globalThis.setTimeout = realTimeout;
    globalThis.clearTimeout = realClear;
    Date.now = realNow;
  });

  const counter = (part: string, extra: object = {}) => {
    const seen = { n: 0, off: () => {} };
    seen.off = changes.watch({
      part: part as "groups",
      read: () => void seen.n++,
      pollMs: 5000,
      ...extra,
    });
    return seen;
  };

  const opened = async () => {
    changes.start();
    await settle();
    await lines.at(-1)!.changed();
    return lines.at(-1)!;
  };

  it("an open stream reads everything once, then only the part it names", async () => {
    const groups = counter("groups");
    const tunnels = counter("tunnels");
    const line = await opened();
    assert.deepStrictEqual([groups.n, tunnels.n], [1, 1]);
    await line.changed("groups", "unknown");
    assert.deepStrictEqual([groups.n, tunnels.n], [2, 1]);
  });

  it("asks nothing by timer while the stream is quiet but alive", async () => {
    const groups = counter("groups");
    const line = await opened();
    for (let i = 0; i < 4; i++) {
      await clock.pass(20_000);
      await line.send(":\n\n");
    }
    assert.strictEqual(groups.n, 1);
    assert.strictEqual(changes.heardAt, 80_000);
    assert.strictEqual(lines.length, 1);
  });

  it("a part that moves by itself keeps its timer", async () => {
    const tunnels = counter("tunnels", { tickMs: 2000 });
    await opened();
    await clock.pass(6000);
    assert.strictEqual(tunnels.n, 4);
  });

  it("polls while the stream is refused and comes back to it", async () => {
    refused = true;
    const groups = counter("groups");
    changes.start();
    await settle();
    await clock.pass(5000);
    assert.strictEqual(groups.n, 1);
    refused = false;
    await clock.pass(RETRY_MS - 5000);
    assert.strictEqual(lines.length, 1);
    const before = groups.n;
    await lines[0].changed();
    assert.strictEqual(groups.n, before + 1);
    await clock.pass(20_000);
    assert.strictEqual(groups.n, before + 1);
  });

  it("the tries to open a stream leave a slow poll its pace", async () => {
    refused = true;
    const slow = counter("settings", { pollMs: 60_000 });
    changes.start();
    await clock.pass(59_000);
    assert.strictEqual(slow.n, 0);
    await clock.pass(2_000);
    assert.strictEqual(slow.n, 1);
  });

  it("a proxy that holds the first event back does not stop the polling", async () => {
    const groups = counter("groups");
    changes.start();
    await clock.pass(OPEN_MS);
    assert.strictEqual(lines[0].signal.aborted, true);
    await clock.pass(5000);
    assert.ok(groups.n >= 1);
    assert.strictEqual(changes.live, false);
  });

  it("a stream that ends is read past at once", async () => {
    const groups = counter("groups");
    const line = await opened();
    await line.end();
    assert.strictEqual(groups.n, 2);
    assert.strictEqual(changes.live, false);
    await clock.pass(5000);
    assert.strictEqual(groups.n, 3);
  });

  it("a stream gone silent counts as lost", async () => {
    const groups = counter("groups");
    await opened();
    await clock.pass(SILENT_MS);
    assert.strictEqual(changes.live, false);
    assert.strictEqual(lines[0].signal.aborted, true);
    assert.strictEqual(groups.n, 2);
  });

  it("a hidden page closes the stream and reads once when it is seen", async () => {
    const groups = counter("groups");
    const journal = counter("journal", { hiddenMs: 30_000 });
    await opened();
    changes.setVisible(false);
    assert.strictEqual(lines[0].signal.aborted, true);
    await clock.pass(60_000);
    assert.deepStrictEqual([groups.n, journal.n], [1, 3]);
    changes.setVisible(true);
    await settle();
    assert.strictEqual(lines.length, 2);
    await lines[1].changed();
    await clock.pass(10_000);
    assert.strictEqual(groups.n, 2);
  });

  it("a page seen again without a stream reads as soon as that is known", async () => {
    const groups = counter("groups");
    await opened();
    changes.setVisible(false);
    refused = true;
    changes.setVisible(true);
    await settle();
    assert.strictEqual(groups.n, 2);
  });

  it("changes during a read are read once more after it", async () => {
    const waiting: (() => void)[] = [];
    let reads = 0;
    changes.watch({
      part: "groups",
      read: () => new Promise<void>((done) => (reads++, waiting.push(done))),
    });
    const line = await opened();
    await line.changed("groups");
    await line.changed("groups");
    assert.strictEqual(reads, 1);
    waiting.shift()!();
    await settle();
    assert.strictEqual(reads, 2);
    waiting.shift()!();
    await settle();
    assert.strictEqual(reads, 2);
  });

  it("a gap holds the next read back and does not lose it", async () => {
    const journal = counter("journal", { gapMs: 2000 });
    const line = await opened();
    await line.changed("journal");
    await clock.pass(1000);
    await line.changed("journal");
    assert.strictEqual(journal.n, 1);
    await clock.pass(1000);
    assert.strictEqual(journal.n, 2);
  });

  it("a failed read is asked again though nothing changes", async () => {
    let answer = false;
    const groups = { n: 0 };
    changes.watch({ part: "groups", pollMs: 5000, read: () => (groups.n++, answer) });
    await opened();
    answer = true;
    await clock.pass(5000);
    assert.strictEqual(groups.n, 2);
    await clock.pass(10_000);
    assert.strictEqual(groups.n, 2);
  });

  it("a watch taken off during a failing read stays off", async () => {
    refused = true;
    let fail = () => {};
    let reads = 0;
    changes.start();
    const off = changes.watch({
      part: "tunnels",
      pollMs: 2000,
      first: true,
      read: () => new Promise((_, no) => (reads++, (fail = () => no(new Error("down"))))),
    });
    off();
    fail();
    await clock.pass(20_000);
    assert.strictEqual(reads, 1);
  });

  it("a watch asked for at once reads before any stream", () => {
    assert.strictEqual(counter("groups", { first: true }).n, 1);
    assert.strictEqual(counter("groups").n, 0);
  });

  it("the pace follows what the last read found", async () => {
    refused = true;
    let ms = 10_000;
    const capture = counter("capture", { pollMs: () => ms });
    changes.start();
    await clock.pass(9000);
    ms = 2000;
    await clock.pass(1000);
    assert.strictEqual(capture.n, 1);
    await clock.pass(2000);
    assert.strictEqual(capture.n, 2);
    ms = 0;
    changes.rearm("capture");
    await clock.pass(60_000);
    assert.strictEqual(capture.n, 2);
  });

  it("a new pace does not forget a read that failed", async () => {
    let answer = false;
    let reads = 0;
    changes.watch({
      part: "autolist",
      pollMs: 5000,
      read: () => (reads++, answer),
    });
    await opened();
    answer = true;
    changes.rearm("autolist");
    await clock.pass(5000);
    assert.strictEqual(reads, 2);
    changes.rearm("autolist");
    await clock.pass(10_000);
    assert.strictEqual(reads, 2);
  });

  it("tells since when the stream that lives now does", async () => {
    await opened();
    assert.strictEqual(changes.liveAt, 0);
    changes.setVisible(false);
    await clock.pass(600_000);
    changes.setVisible(true);
    await settle();
    await lines[1].changed();
    assert.strictEqual(changes.liveAt, 600_000);
  });

  it("a slow answer is followed by a whole pause", async () => {
    refused = true;
    const asked: number[] = [];
    changes.start();
    changes.watch({
      part: "tunnels",
      pollMs: 2000,
      first: true,
      read: () => {
        asked.push(clock.now);
        return new Promise((done) => setTimeout(() => done(false), 4000));
      },
    });
    await clock.pass(13_000);
    assert.deepStrictEqual(asked, [0, 6000, 12_000]);
  });

  it("a gap does not make a poll slower", async () => {
    refused = true;
    const journal = counter("journal", { pollMs: 2000, gapMs: 2000, first: true });
    changes.start();
    await settle();
    await clock.pass(6500);
    assert.strictEqual(journal.n, 4);
  });

  it("reads a part when asked to, after the read under way", async () => {
    const waiting: (() => void)[] = [];
    let reads = 0;
    changes.start();
    changes.watch({
      part: "autolist",
      read: () => new Promise<void>((done) => (reads++, waiting.push(done))),
    });
    changes.read("autolist");
    changes.read("autolist");
    changes.read("groups");
    assert.strictEqual(reads, 1);
    waiting[0]();
    await settle();
    assert.strictEqual(reads, 2);
  });

  it("stops with the sign-out and follows again after a sign-in", async () => {
    const groups = counter("groups");
    await opened();
    changes.stop();
    assert.strictEqual(lines[0].signal.aborted, true);
    assert.strictEqual(changes.live, false);
    await clock.pass(60_000);
    assert.strictEqual(groups.n, 1);
    const line = await opened();
    assert.strictEqual(groups.n, 2);
    await line.changed("groups");
    assert.strictEqual(groups.n, 3);
  });

  it("a part no longer watched is not read", async () => {
    const groups = counter("groups");
    const line = await opened();
    groups.off();
    await line.changed("groups");
    await clock.pass(10_000);
    assert.strictEqual(groups.n, 1);
  });
});
