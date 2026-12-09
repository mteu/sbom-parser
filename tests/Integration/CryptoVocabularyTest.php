<?php

declare(strict_types=1);

/*
 * This file is part of the package "mteu/sbom-parser".
 *
 * Copyright (C) 2026 Martin Adler <mteu@mailbox.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

namespace mteu\SbomParser\Tests\Integration;

use mteu\SbomParser\Entity\CertificateLifecycleState;
use mteu\SbomParser\Entity\CommonCertificateExtensionName;
use mteu\SbomParser\Entity\ProtocolType;
use mteu\SbomParser\Entity\RelatedCryptoMaterialState;
use mteu\SbomParser\Entity\RelatedCryptoMaterialType;
use mteu\SbomParser\Parser\CycloneDxParser;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Pins the cryptographic asset enums against the schemas. Unlike the
 * analysis vocabulary, these grew between spec versions, so one enum holds
 * the union of every supported version. A value a schema adds or drops has
 * to fail here before a valid document fails to parse.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
final class CryptoVocabularyTest extends TestCase
{
    private const string CRYPTO_PROPERTIES = 'definitions/cryptoProperties/properties';

    /**
     * @return iterable<string, array{class-string<\BackedEnum>, string}>
     */
    public static function vocabularyProvider(): iterable
    {
        yield 'ProtocolType' => [
            ProtocolType::class,
            self::CRYPTO_PROPERTIES . '/protocolProperties/properties/type',
        ];
        yield 'RelatedCryptoMaterialType' => [
            RelatedCryptoMaterialType::class,
            self::CRYPTO_PROPERTIES . '/relatedCryptoMaterialProperties/properties/type',
        ];
        yield 'RelatedCryptoMaterialState' => [
            RelatedCryptoMaterialState::class,
            self::CRYPTO_PROPERTIES . '/relatedCryptoMaterialProperties/properties/state',
        ];
        yield 'CertificateLifecycleState' => [
            CertificateLifecycleState::class,
            self::CRYPTO_PROPERTIES . '/certificateProperties/properties/certificateState/items/oneOf/0/properties/state',
        ];
        yield 'CommonCertificateExtensionName' => [
            CommonCertificateExtensionName::class,
            self::CRYPTO_PROPERTIES . '/certificateProperties/properties/certificateExtensions/items/oneOf/0/properties/commonExtensionName',
        ];
    }

    /**
     * @param class-string<\BackedEnum> $enum
     */
    #[Test]
    #[DataProvider('vocabularyProvider')]
    public function enumHoldsTheUnionOfEverySchemaVocabulary(string $enum, string $pointer): void
    {
        $schemaValues = [];
        foreach (CycloneDxParser::SUPPORTED_VERSIONS as $version) {
            $schemaValues = [...$schemaValues, ...self::readEnumValues($version, $pointer)];
        }

        self::assertNotSame([], $schemaValues, "No supported schema has an enum at $pointer.");

        $schemaValues = array_values(array_unique($schemaValues));
        $enumValues = array_map(static fn (\BackedEnum $case): string => (string)$case->value, $enum::cases());

        sort($schemaValues);
        sort($enumValues);
        self::assertSame($schemaValues, $enumValues);
    }

    /**
     * @return list<string> empty when the spec version has no such enum
     */
    private static function readEnumValues(string $version, string $pointer): array
    {
        $path = dirname(__DIR__) . "/Fixtures/schemas/bom-$version.schema.json";
        $node = json_decode((string)file_get_contents($path), true, flags: JSON_THROW_ON_ERROR);

        foreach (explode('/', $pointer) as $key) {
            if (!is_array($node) || !array_key_exists($key, $node)) {
                return [];
            }

            $node = $node[$key];
        }

        self::assertIsArray($node);
        $values = $node['enum'] ?? [];
        self::assertIsArray($values);
        self::assertContainsOnlyString($values);

        return array_values($values);
    }
}
