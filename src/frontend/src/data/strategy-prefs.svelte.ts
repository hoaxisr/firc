import { persistedState } from "../utils/persisted-state.svelte";

export const strategyPrefs = persistedState("strategies_open", { open: false });
