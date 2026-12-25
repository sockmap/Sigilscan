import js from '@eslint/js'
import hooks from 'eslint-plugin-react-hooks'
import { defineConfig, globalIgnores } from 'eslint/config'
import tseslint from 'typescript-eslint'

export default defineConfig([
  globalIgnores(['node_modules', 'shots']),
  { files: ['src/**/*.{ts,tsx}'], extends: [js.configs.recommended, tseslint.configs.strict, hooks.configs.flat['recommended-latest']] },
])
