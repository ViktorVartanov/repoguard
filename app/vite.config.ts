import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Порт фиксированный: Tauri ждёт фронтенд на 1420
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 1420, strictPort: true, watch: { ignored: ["**/src-tauri/**"] } },
  build: { target: "es2021", chunkSizeWarningLimit: 1500 },
});
