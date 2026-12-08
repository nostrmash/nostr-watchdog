import Watchdog, { ProbeLocation as Location } from "./build/worker/shim.mjs";

export { MarmotSender } from "../watchdog-marmot-worker/worker/build/worker/shim.mjs";

function monitoringBindings(env) {
  // Only the Durable Object needs the key that opens persisted Marmot state.
  const bindings = { ...env };
  delete bindings.MARMOT_STORAGE_KEY;
  return bindings;
}

// One other location a failed check is repeated from. It is created only
// when the PROBE_LOCATION binding exists and PROBE_LOCATIONS names a hint.
export class ProbeLocation {
  constructor(state, env) {
    this.location = new Location(state, monitoringBindings(env));
  }

  fetch(request) {
    return this.location.fetch(request);
  }
}

export default {
  fetch(request, env, ctx) {
    return new Watchdog(ctx, monitoringBindings(env)).fetch(request);
  },
  scheduled(event, env, ctx) {
    return new Watchdog(ctx, monitoringBindings(env)).scheduled(event);
  },
};
