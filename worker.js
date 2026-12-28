import { onRequest } from "./functions/api/register.js";

export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    if (url.pathname === "/api/register") {
      return onRequest({ request, env, ctx });
    }
    return env.ASSETS.fetch(request);
  },
};
