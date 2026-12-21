// Vitest setup: unmount rendered components after every test (Testing
// Library only does this automatically when test globals are enabled).
import { cleanup } from "@testing-library/react";
import { afterEach } from "vitest";

// jsdom does not implement scrolling; the router calls it on navigation.
window.scrollTo = () => undefined;

afterEach(() => {
  cleanup();
});
