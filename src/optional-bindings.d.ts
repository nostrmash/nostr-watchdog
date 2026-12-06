// These secrets are optional in Wrangler and are read only when their features are enabled.
interface Env {
  STATUS_READ_TOKEN?: string;
  READ_GATEWAY_HEALTH_TOKEN?: string;
  PUBLISH_GATEWAY_HEALTH_TOKEN?: string;
}
