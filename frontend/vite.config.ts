import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: Number(process.env.VITE_DEV_PORT || 3001),
    proxy: {
      "/api": process.env.VITE_API_URL || "http://localhost:8000",
    },
  },
});
