import { token } from "./auth.svelte";

import { Changes } from "../utils/changes";
import { API_BASE } from "../utils/fetcher";

export const changes = new Changes(async (signal) => {
  const response = await fetch(`${API_BASE}/system/changes`, {
    signal,
    headers: { "X-Firc-Token": token.current ?? "" },
  });
  if (response.status === 401) token.reset();
  if (!response.ok) {
    void response.body?.cancel();
    throw new Error(`the change stream answered ${response.status}`);
  }
  return response;
});

export function followChanges(): () => void {
  const onVisibility = () => changes.setVisible(document.visibilityState === "visible");
  changes.start(document.visibilityState === "visible");
  document.addEventListener("visibilitychange", onVisibility);
  return () => {
    document.removeEventListener("visibilitychange", onVisibility);
    changes.stop();
  };
}
