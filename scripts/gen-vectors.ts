// Writes test-vectors/e2e-v1.json. Run: npm run vectors
import { writeFileSync } from 'node:fs'
import { buildVectors } from './vectors.ts'

writeFileSync(new URL('../test-vectors/e2e-v1.json', import.meta.url), JSON.stringify(await buildVectors(), null, 2) + '\n')
