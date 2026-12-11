/// <reference types="vitest" />
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

// The dev server proxies the API so the browser talks to one origin and the
// backend's CORS setting (http://localhost:3000) also works without the proxy.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, ".", "");
  const backend = env.REVOKRAG_BACKEND_URL || "http://127.0.0.1:8000";
  const proxy = {
    "/api": { target: backend, changeOrigin: false, timeout: 0, proxyTimeout: 0 },
    "/health": { target: backend, changeOrigin: false },
  };
  return {
    plugins: [react()],
    server: { port: 3000, strictPort: true, host: "localhost", proxy },
    preview: { port: 3000, strictPort: true, host: "localhost", proxy },
    test: {
      environment: "jsdom",
      globals: true,
      setupFiles: ["./src/test/setup.ts"],
      css: false,
    },
  };
});
