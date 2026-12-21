// Entry point of the client portal (served at /portal/, internet-facing).
// A separate bundle: nothing from src/internal may be imported.
import "../shared/styles.css";
import { applyTheme, readTheme } from "../shared/theme";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { createPortalRouter } from "./router";

const queryClient = new QueryClient({
  defaultOptions: { queries: { retry: false, refetchOnWindowFocus: false } },
});
const router = createPortalRouter();

// The stored theme before the first paint of the application.
applyTheme(readTheme());

const container = document.getElementById("root");
if (container === null) {
  throw new Error("missing #root element");
}
createRoot(container).render(
  <StrictMode>
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  </StrictMode>,
);
