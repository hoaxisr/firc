import { persistedState } from "../utils/persisted-state.svelte";

/* Browser-only view preferences for the groups page; a build that does not know the key just ignores it. */
export const groupPrefs = persistedState("groups_view", { compact: false });
