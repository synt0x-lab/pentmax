// Vitest setup: unmount rendered components after every test (Testing
// Library only does this automatically when test globals are enabled).
import { cleanup, configure } from "@testing-library/react";
import { afterEach } from "vitest";

// findBy… and waitFor wait up to 1 s by default. `task test` runs the Go
// tests with the race detector on every core at the same time, and under
// that load a route with several queries took longer than 1 s to render
// (the portal questionnaire list). A passing test returns as soon as its
// element appears, so the longer limit only delays a real failure.
configure({ asyncUtilTimeout: 5000 });

// jsdom does not implement scrolling; the router calls it on navigation.
window.scrollTo = () => undefined;

afterEach(() => {
  cleanup();
});
