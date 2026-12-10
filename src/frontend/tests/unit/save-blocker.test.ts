import assert from "node:assert";

import { saveBlocker, saveBlockerText } from "../../src/modules/groups/save-blocker.ts";

const t = (key: string) => key;

Deno.test("save_blocker_names_rules_first_then_list_address_then_sync", () => {
  const all = { invalidRules: 2, validListUrls: false, listSyncing: true };
  assert.deepStrictEqual(saveBlocker(all), "rules");
  assert.deepStrictEqual(saveBlocker({ ...all, invalidRules: 0 }), "list-url");
  assert.deepStrictEqual(
    saveBlocker({ ...all, invalidRules: 0, validListUrls: true }),
    "list-sync",
  );
  assert.deepStrictEqual(
    saveBlocker({ invalidRules: 0, validListUrls: true, listSyncing: false }),
    null,
  );
});

Deno.test("save_blocker_text_says_each_reason_and_nothing_when_free", () => {
  assert.deepStrictEqual(saveBlockerText("rules", t), "Some rules are empty or invalid");
  assert.deepStrictEqual(saveBlockerText("list-url", t), "A list address is invalid or repeated");
  assert.deepStrictEqual(
    saveBlockerText("list-sync", t),
    "A list with edited rules is still syncing",
  );
  assert.deepStrictEqual(saveBlockerText(null, t), undefined);
});
