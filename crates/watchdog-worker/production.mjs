import Watchdog from "./build/worker/shim.mjs";

export { MarmotSender } from "../watchdog-marmot-worker/worker/build/worker/shim.mjs";

function monitoringBindings(env) {
  // Only the Durable Object needs the key that opens persisted Marmot state.
  const bindings = { ...env };
  delete bindings.MARMOT_STORAGE_KEY;
  return bindings;
}

export default {
  fetch(request, env, ctx) {
    return new Watchdog(ctx, monitoringBindings(env)).fetch(request);
  },
  scheduled(event, env, ctx) {
    return new Watchdog(ctx, monitoringBindings(env)).scheduled(event);
  },
};
