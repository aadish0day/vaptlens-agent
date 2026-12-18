/* DB Studio build: its own page and output, so it never ships inside the main app's dist/.
   npm run build:dbconsole → dbconsole/dist (served by dbconsole/server.mjs)
   npm run dev:dbconsole   → http://localhost:5174/dbconsole/ with /api proxied to a running server.mjs on 5050 */
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { fileURLToPath, URL } from "node:url";

const root = fileURLToPath(new URL("..", import.meta.url));
export default defineConfig({
  root,
  base: "/",
  publicDir: false,
  plugins: [react({ jsxRuntime: "classic" })],
  resolve: { alias: { "@": fileURLToPath(new URL("../src", import.meta.url)) } },
  server: { port: 5174, proxy: { "/api": process.env.DBCONSOLE_URL || "http://127.0.0.1:5050" } },
  build: {
    target: "es2019",
    outDir: fileURLToPath(new URL("./dist", import.meta.url)),
    emptyOutDir: true,
    rollupOptions: { input: fileURLToPath(new URL("./index.html", import.meta.url)) },
  },
});
