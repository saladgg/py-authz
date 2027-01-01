import { defineConfig } from "@hey-api/openapi-ts";

export default defineConfig({
  input: "openapi.json",
  output: "src/lib/api-schema",
  plugins: ["@hey-api/typescript"],
});
