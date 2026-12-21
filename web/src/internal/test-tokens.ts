// Test helper: answers the API token lists that the Account page and the
// user detail load with no tokens, so that tests of other sections
// need not stub them.
import { json, problem, type Handler } from "../shared/test-api";

export const noTokens = {
  items: [],
  default_lifetime_days: 30,
  max_lifetime_days: 90,
  max_per_user: 20,
};

export const tokenFallback: Handler = (req) =>
  req.method === "GET" && new URL(req.url).pathname.endsWith("/tokens") ? json(200, noTokens) : problem(404);
