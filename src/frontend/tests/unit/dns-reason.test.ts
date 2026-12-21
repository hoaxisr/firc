import assert from "node:assert";
import { describe, it } from "jsr:@std/testing@1.0.19/bdd";

import ru from "../../src/locales/ru.json" with { type: "json" };
import { dnsReason } from "../../src/utils/dns-reason.ts";

const RU = ru as Record<string, string>;
const t = (k: string) => RU[k] ?? `?${k}`;

describe("a DNS reason", () => {
  it("names the host the route's or the group's DNS did not resolve", () => {
    assert.strictEqual(
      dnsReason("the route's DNS did not resolve sub.$&.example", t),
      "DNS маршрута не разрешил sub.$&.example",
    );
    assert.strictEqual(
      dnsReason("the group's DNS did not resolve list.example", t),
      "DNS группы не разрешил list.example",
    );
  });

  it("says the connection left the addresses of the route's or the group's DNS", () => {
    assert.strictEqual(
      dnsReason("the connection left the addresses the route's DNS gave", t),
      "соединение ушло с адресов, которые дал DNS маршрута",
    );
    assert.strictEqual(
      dnsReason("the connection left the addresses the group's DNS gave", t),
      "соединение ушло с адресов, которые дал DNS группы",
    );
  });

  it("leaves every other text to its caller", () => {
    assert.strictEqual(dnsReason("the route's DNS did not resolve ", t), undefined);
    assert.strictEqual(dnsReason("the connection left the addresses tun1 gave", t), undefined);
    assert.strictEqual(dnsReason("interface eth3 is down", t), undefined);
  });
});
