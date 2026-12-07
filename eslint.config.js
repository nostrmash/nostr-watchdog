import js from "@eslint/js";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: [
      "node_modules/**",
      "dist/**",
      "**/.wrangler/**",
      "crates/watchdog-worker/build/**",
      "crates/watchdog-marmot-worker/worker/build/**",
      "coverage/**",
      "**/target/**",
    ],
  },
  {
    files: ["scripts/**/*.mjs", "tests/**/*.mjs", "crates/watchdog-marmot-worker/worker/*.mjs"],
    languageOptions: {
      globals: {
        Buffer: "readonly",
        URL: "readonly",
        clearTimeout: "readonly",
        console: "readonly",
        process: "readonly",
        setTimeout: "readonly",
      },
    },
  },
  {
    // The page script embedded in the Rust engine. It runs in a browser.
    files: ["crates/watchdog-engine/src/ui/*.js"],
    languageOptions: {
      sourceType: "script",
      globals: {
        document: "readonly",
        fetch: "readonly",
        sessionStorage: "readonly",
        setInterval: "readonly",
        setTimeout: "readonly",
      },
    },
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      "@typescript-eslint/no-unused-vars": [
        "error",
        { argsIgnorePattern: "^_", caughtErrorsIgnorePattern: "^_" },
      ],
    },
  },
);
