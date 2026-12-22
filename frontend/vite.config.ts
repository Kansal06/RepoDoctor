import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  // The content security policy allows only files from this origin, so nothing may be inlined.
  build: { assetsInlineLimit: 0 },
  // changeOrigin rewrites Host, so the backend needs no exception for development.
  server: { host: "127.0.0.1", proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: true } } },
});
