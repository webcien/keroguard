<?php

declare(strict_types=1);

namespace KeroGuard\Client\Tests;

use PHPUnit\Framework\TestCase;
use KeroGuard\Client\FormHash;

final class FormHashVectorsTest extends TestCase
{
    public function testMatchesSharedFormHashVectorsBitForBit(): void
    {
        $path = dirname(__DIR__, 4) . '/tests/vectors/paseto_v4_and_mac.json';
        $raw = file_get_contents($path);
        self::assertIsString($raw);
        $doc = json_decode($raw, true, 16, JSON_THROW_ON_ERROR);
        self::assertIsArray($doc);
        $vectors = $doc['form_hash_vectors'] ?? null;
        self::assertIsArray($vectors);
        self::assertGreaterThanOrEqual(3, count($vectors));

        foreach ($vectors as $v) {
            self::assertIsArray($v);
            $action = $v['action'] ?? null;
            $namesRaw = $v['field_names'] ?? null;
            $fieldsRaw = $v['fields'] ?? null;
            $expSchema = $v['expected_schema_hash'] ?? null;
            $expForm = $v['expected_form_hash'] ?? null;

            self::assertIsString($action);
            self::assertIsArray($namesRaw);
            self::assertIsArray($fieldsRaw);
            self::assertIsString($expSchema);
            self::assertIsString($expForm);

            $names = [];
            foreach ($namesRaw as $n) {
                self::assertIsString($n);
                $names[] = $n;
            }
            $fields = [];
            foreach ($fieldsRaw as $k => $val) {
                self::assertIsString($k);
                self::assertIsString($val);
                $fields[$k] = $val;
            }

            self::assertSame($expSchema, FormHash::computeSchemaHash($action, $names));
            self::assertSame($expForm, FormHash::computeFormHash($action, $fields));
        }
    }
}
