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

use mteu\SbomParser\Entity\Bom;
use mteu\SbomParser\Parser\CycloneDxParser;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * Integration tests for large and pathological SBOM structures.
 *
 * Exercises performance, memory usage, and robustness against real-world
 * large payloads that could stress the parser or surface O(n²) regressions.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
final class LargeSbomPerformanceTest extends TestCase
{
    #[Test]
    public function parseLargeWideComponentListCompletesWithinTimeAndMemoryBounds(): void
    {
        $memStart = memory_get_usage(true);
        $timeStart = microtime(true);

        $components = [];
        for ($i = 0; $i < 1000; $i++) {
            $components[] = [
                'type' => 'library',
                'name' => "component-{$i}",
                'version' => '1.0.0',
                'purl' => "pkg:npm/package-{$i}@1.0.0",
            ];
        }

        $data = [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.6',
            'components' => $components,
        ];

        $parser = new CycloneDxParser();
        $bom = $parser->parseFromArray($data);

        $timeElapsed = microtime(true) - $timeStart;
        $memPeak = memory_get_peak_usage(true);
        $memUsed = $memPeak - $memStart;

        self::assertInstanceOf(Bom::class, $bom);
        self::assertCount(1000, $bom->components ?? []);

        self::assertLessThan(5.0, $timeElapsed, "Parse time {$timeElapsed}s exceeds 5s bound");
        self::assertLessThan(50 * 1024 * 1024, $memUsed, "Memory used " . ($memUsed / 1024 / 1024) . "MB exceeds 50MB bound");
    }

    #[Test]
    public function parseDeeplyNestedComponentsCompletesWithinTimeAndMemoryBounds(): void
    {
        $memStart = memory_get_usage(true);
        $timeStart = microtime(true);

        $deepComponent = [
            'type' => 'library',
            'name' => 'leaf-component',
            'version' => '1.0.0',
        ];

        for ($depth = 0; $depth < 50; $depth++) {
            $deepComponent = [
                'type' => 'library',
                'name' => "parent-level-{$depth}",
                'version' => '1.0.0',
                'components' => [$deepComponent],
            ];
        }

        $data = [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.6',
            'components' => [$deepComponent],
        ];

        $parser = new CycloneDxParser();
        $bom = $parser->parseFromArray($data);

        $timeElapsed = microtime(true) - $timeStart;
        $memPeak = memory_get_peak_usage(true);
        $memUsed = $memPeak - $memStart;

        self::assertInstanceOf(Bom::class, $bom);

        self::assertLessThan(5.0, $timeElapsed, "Parse time {$timeElapsed}s exceeds 5s bound");
        self::assertLessThan(50 * 1024 * 1024, $memUsed, "Memory used " . ($memUsed / 1024 / 1024) . "MB exceeds 50MB bound");
    }

    #[Test]
    public function parseLargeMetadataWithManyPropertiesCompletesWithinBounds(): void
    {
        $memStart = memory_get_usage(true);
        $timeStart = microtime(true);

        $properties = [];
        for ($i = 0; $i < 5000; $i++) {
            $properties[] = [
                'name' => "property-{$i}",
                'value' => "value-{$i}-" . str_repeat('x', 30),
            ];
        }

        $data = [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.6',
            'metadata' => [
                'timestamp' => '2025-01-01T00:00:00Z',
                'tools' => [
                    ['name' => 'test-tool', 'version' => '1.0'],
                ],
                'properties' => $properties,
            ],
        ];

        $parser = new CycloneDxParser();
        $bom = $parser->parseFromArray($data);

        $timeElapsed = microtime(true) - $timeStart;
        $memPeak = memory_get_peak_usage(true);
        $memUsed = $memPeak - $memStart;

        self::assertInstanceOf(Bom::class, $bom);

        self::assertLessThan(5.0, $timeElapsed, "Parse time {$timeElapsed}s exceeds 5s bound");
        self::assertLessThan(50 * 1024 * 1024, $memUsed, "Memory used " . ($memUsed / 1024 / 1024) . "MB exceeds 50MB bound");
    }

    #[Test]
    public function parseCombinedLargeAndDeepStructureCompletesWithinBounds(): void
    {
        $memStart = memory_get_usage(true);
        $timeStart = microtime(true);

        $components = [];
        for ($i = 0; $i < 100; $i++) {
            $leaf = ['type' => 'library', 'name' => "leaf-{$i}-0"];

            for ($depth = 1; $depth < 10; $depth++) {
                $leaf = [
                    'type' => 'library',
                    'name' => "nested-{$i}-{$depth}",
                    'components' => [$leaf],
                ];
            }

            $components[] = $leaf;
        }

        $data = [
            'bomFormat' => 'CycloneDX',
            'specVersion' => '1.6',
            'components' => $components,
        ];

        $parser = new CycloneDxParser();
        $bom = $parser->parseFromArray($data);

        $timeElapsed = microtime(true) - $timeStart;
        $memPeak = memory_get_peak_usage(true);
        $memUsed = $memPeak - $memStart;

        self::assertInstanceOf(Bom::class, $bom);

        self::assertLessThan(5.0, $timeElapsed, "Parse time {$timeElapsed}s exceeds 5s bound");
        self::assertLessThan(50 * 1024 * 1024, $memUsed, "Memory used " . ($memUsed / 1024 / 1024) . "MB exceeds 50MB bound");
    }
}
