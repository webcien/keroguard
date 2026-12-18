import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { computeFormHash, computeFormSchemaHash } from '../src/form-hash.ts';

interface FormHashVector {
  id: string;
  action: string;
  field_names: string[];
  fields: Record<string, string>;
  expected_schema_hash: string;
  expected_form_hash: string;
}

interface VectorFile {
  form_hash_vectors: FormHashVector[];
}

describe('form_hash and form_schema_hash cross-language parity with PHP 8.6', () => {
  const vectorPath = resolve(process.cwd(), '../../tests/vectors/paseto_v4_and_mac.json');
  const doc = JSON.parse(readFileSync(vectorPath, 'utf8')) as VectorFile;

  it('matches every shared form_hash vector bit-for-bit', async () => {
    expect(doc.form_hash_vectors.length).toBeGreaterThanOrEqual(3);

    for (const v of doc.form_hash_vectors) {
      const schemaHash = await computeFormSchemaHash(v.action, v.field_names);
      const formHash = await computeFormHash(v.action, v.fields);
      expect(schemaHash, `schema_hash mismatch for ${v.id}`).toBe(v.expected_schema_hash);
      expect(formHash, `form_hash mismatch for ${v.id}`).toBe(v.expected_form_hash);
    }
  });
});
