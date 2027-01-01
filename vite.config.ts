import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath, URL } from "node:url";

// Classic JSX runtime keeps React.createElement semantics identical to the original build.
export default defineConfig({
  base: "./",
  plugins: [react({ jsxRuntime: "classic" })],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  server: {
    /* loopback only, with Vite's Host check (localhost and IPs): others on the network can't reach the dev server and
       DNS rebinding is refused (N8). The Docker dev image passes --host 0.0.0.0 itself; on a LAN use --host */
    host: "127.0.0.1",
    port: 5173,
    proxy: { "/api": process.env.SYNC_URL || "http://localhost:8787" },
  },
  build: {
    target: "es2019",
    sourcemap: process.env.SOURCEMAP === "true",
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      /* "/" is the landing page (src/landing/); the app is its own page at /app/ */
      input: {
        main: fileURLToPath(new URL("./index.html", import.meta.url)),
        app: fileURLToPath(new URL("./app/index.html", import.meta.url)),
      },
      output: {
        manualChunks: {
          react: ["react", "react-dom", "react-grid-layout"],
          /* no manual chunk for jspdf/html2canvas: they load on demand (export.ts), and a manual chunk took Vite's
             preload helper with it, so every page preloaded 600 KB of PDF code (BUG-P04-18 / P11-08) */
          csv: ["papaparse"],
        },
      },
    },
  },
});
