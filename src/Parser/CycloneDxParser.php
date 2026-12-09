<?php

declare(strict_types=1);

/*
 * This file is part of the package "mteu/sbom-parser".
 *
 * Copyright (C) 2025 Martin Adler <mteu@mailbox.org>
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

namespace mteu\SbomParser\Parser;

use CuyZ\Valinor\Mapper\MappingError;
use CuyZ\Valinor\Mapper\Tree\Message\MessageBuilder;
use CuyZ\Valinor\Mapper\TreeMapper;
use CuyZ\Valinor\MapperBuilder;
use mteu\SbomParser\Entity\Bom;
use mteu\SbomParser\Exception\ParseErrorDetail;
use mteu\SbomParser\Exception\SbomParseException;
use mteu\SbomParser\Parser\Configuration\CycloneDxParserOptions;
use mteu\SbomParser\Parser\Mapping\EntityEnumConstructors;
use mteu\SbomParser\Parser\Mapping\IkeV2TransformConstructors;

/**
 * Type-Safe SBOM Parser.
 *
 * Parses CycloneDX 1.4+ SBOM files using Valinor for comprehensive type validation
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
final readonly class CycloneDxParser implements Parser
{
    public const array SUPPORTED_VERSIONS = ['1.4', '1.5', '1.6', '1.7'];

    private const int JSON_MAX_DEPTH = 64;

    private const int FILE_TYPE_MASK = 0o170000;

    private const int REGULAR_FILE_TYPE = 0o100000;

    private const array SCHEMA_KEY_ALIASES = [
        'bom-ref' => 'bomRef',
        'mime-type' => 'mimeType',
        'x-trust-boundary' => 'xTrustBoundary',
    ];

    private TreeMapper $mapper;

    public function __construct(
        private CycloneDxParserOptions $options = new CycloneDxParserOptions(),
    ) {
        $this->mapper = (new MapperBuilder())
            ->registerConstructor(
                static fn (string $value): \DateTimeImmutable => self::parseTimestamp($value),
                ...(new EntityEnumConstructors())->list(),
                ...(new IkeV2TransformConstructors())->list(),
            )
            ->registerKeyConverter(
                static fn (string $key): string => self::SCHEMA_KEY_ALIASES[$key] ?? $key,
            )
            ->allowSuperfluousKeys()
            ->mapper();
    }

    public function parseFromFile(string $filePath): Bom
    {
        $content = $this->readFile($filePath);
        $data = $this->decodeJson($content);
        unset($content);

        return $this->parseFromArray($data);
    }

    public function parseFromJson(string $json): Bom
    {
        return $this->parseFromArray($this->decodeJson($json));
    }

    /**
     * @param array<string, mixed> $data
     */
    public function parseFromArray(array $data): Bom
    {
        $this->validateDataStructure($data);
        $this->enforceNodeBudget($data);
        $data = $this->normalizeLegacyTools($data);

        try {
            return $this->mapper->map(Bom::class, $data);
        } catch (MappingError $e) {
            throw SbomParseException::mappingFailed($this->collectErrorDetails($e), $e);
        }
    }

    /**
     * @return list<ParseErrorDetail>
     */
    private function collectErrorDetails(MappingError $error): array
    {
        $details = [];

        foreach ($error->messages()->errors() as $nodeMessage) {
            $details[] = new ParseErrorDetail($nodeMessage->path(), $nodeMessage->toString());
        }

        return $details;
    }

    /**
     * The specification models metadata.tools as a choice between the
     * 1.5 object, keyed by `components` and `services`, and the earlier
     * array of tool objects. Both shapes are arrays once decoded, and
     * the mapper is configured to allow superfluous keys, so it cannot
     * tell them apart: it would match the array form against {@see Tools}
     * and silently discard every entry.
     *
     * Moving the array form under a dedicated key resolves the choice
     * before mapping, leaving {@see Tools} unambiguous.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    private function normalizeLegacyTools(array $data): array
    {
        if (!is_array($data['metadata'] ?? null)) {
            return $data;
        }

        $metadata = $data['metadata'];
        $tools = $metadata['tools'] ?? null;

        if (!is_array($tools) || !array_is_list($tools)) {
            return $data;
        }

        $metadata['tools'] = ['legacyTools' => $tools];
        $data['metadata'] = $metadata;

        return $data;
    }

    /**
     * Walk the decoded structure once and abort if the total number of
     * values exceeds {@see CycloneDxParserOptions::$maxNodes}. Protects
     * against wide JSON payloads that fit under the file-size cap but
     * would otherwise blow up memory during Valinor mapping.
     *
     * @param array<int|string, mixed> $data
     * @throws SbomParseException
     */
    private function enforceNodeBudget(array $data): void
    {
        $count = 0;
        $stack = [$data];

        while ($stack !== []) {
            $current = array_pop($stack);
            foreach ($current as $value) {
                $count++;
                if ($count > $this->options->maxNodes) {
                    throw SbomParseException::validationFailed(
                        sprintf(
                            'Decoded SBOM exceeds maximum node count of %d',
                            $this->options->maxNodes,
                        )
                    );
                }
                if (is_array($value)) {
                    $stack[] = $value;
                }
            }
        }
    }

    /**
     * Valinor's built-in date formats match a trailing `Z` only as a literal
     * letter, so the date ends up in the server's default time zone. Reading
     * the offset with `P` keeps `Z` as UTC.
     *
     * @pure
     */
    private static function parseTimestamp(string $value): \DateTimeImmutable
    {
        // createFromFormat() throws a \ValueError on a NUL byte instead of returning false, and Valinor lets it through.
        if (str_contains($value, "\0")) {
            throw self::invalidTimestamp();
        }

        $dateTime = substr($value, 0, 19);
        $offset = substr($value, 19);
        $microseconds = '000000';

        if (str_starts_with($offset, '.')) {
            $digits = strspn($offset, '0123456789', 1);
            if ($digits === 0) {
                throw self::invalidTimestamp();
            }

            // PHP keeps microseconds only. Finer fractions, such as the nanoseconds Go writes, are cut instead of rejected.
            $microseconds = str_pad(substr($offset, 1, min($digits, 6)), 6, '0');
            $offset = substr($offset, 1 + $digits);
        }

        $timestamp = \DateTimeImmutable::createFromFormat('Y-m-d\TH:i:s.uP', $dateTime . '.' . $microseconds . $offset);

        // createFromFormat() accepts unpadded fields and offsets such as "+0200" or "GMT", and silently rolls an
        // impossible date such as month 13 over into the next year. Only a result that reads back as the input is
        // RFC 3339.
        if ($timestamp === false
            || $timestamp->format('Y-m-d\TH:i:s') !== $dateTime
            || !in_array($offset, ['Z', '-00:00', $timestamp->format('P')], true)
        ) {
            throw self::invalidTimestamp();
        }

        return $timestamp;
    }

    /**
     * @pure
     */
    private static function invalidTimestamp(): \Throwable
    {
        return MessageBuilder::newError('Value {source_value} is not an RFC 3339 timestamp.')
            ->withCode('invalid_timestamp')
            ->build();
    }

    /** @codeCoverageIgnore */
    public function getSupportedFormats(): array
    {
        return ['json'];
    }

    public function isValidSbomFile(string $filePath): bool
    {
        try {
            $content = $this->readFile($filePath);

            return $this->isValidSbomJson($content);
        } catch (SbomParseException) {
            return false;
        }
    }

    /**
     * The file is opened once, and every later check and the read go through that handle. A name checked first and
     * opened later can be swapped for a symlink or a FIFO in between.
     *
     * @throws SbomParseException
     */
    private function readFile(string $filePath): string
    {
        $resolvedFilePath = $this->resolveSbomPath($filePath);
        $handle = $this->openRegularFile($filePath, $resolvedFilePath);

        try {
            return $this->readWithinSizeLimit($handle, $filePath);
        } finally {
            fclose($handle);
        }
    }

    /**
     * @return resource
     * @throws SbomParseException
     */
    private function openRegularFile(string $filePath, string $resolvedFilePath)
    {
        if (!file_exists($resolvedFilePath)) {
            throw SbomParseException::validationFailed(sprintf('File not found: %s', $filePath));
        }

        if (!is_readable($resolvedFilePath)) {
            throw SbomParseException::validationFailed(sprintf('File not readable: %s', $filePath));
        }

        // "n" opens with O_NONBLOCK, so a FIFO cannot block the open. It is rejected right after.
        $handle = fopen($resolvedFilePath, 'rbn');
        if ($handle === false) {
            throw SbomParseException::validationFailed(sprintf('Could not read file: %s', $filePath));
        }

        $openedFile = fstat($handle);
        if ($openedFile === false || ($openedFile['mode'] & self::FILE_TYPE_MASK) !== self::REGULAR_FILE_TYPE) {
            fclose($handle);
            throw SbomParseException::validationFailed(sprintf('Not a regular file: %s', $filePath));
        }

        // lstat() does not follow a symlink in the last segment. A file swapped for a symlink after the path was
        // resolved therefore has a different inode than the file that was opened.
        $checkedFile = lstat($resolvedFilePath);
        if ($checkedFile === false
            || $checkedFile['dev'] !== $openedFile['dev']
            || $checkedFile['ino'] !== $openedFile['ino']
        ) {
            fclose($handle);
            throw SbomParseException::validationFailed(sprintf('File changed while it was opened: %s', $filePath));
        }

        return $handle;
    }

    /**
     * @param resource $handle
     * @throws SbomParseException
     */
    private function readWithinSizeLimit($handle, string $filePath): string
    {
        $openedFile = fstat($handle);
        if ($openedFile === false) {
            throw SbomParseException::validationFailed(sprintf('Could not determine file size: %s', $filePath));
        }

        $fileSize = $openedFile['size'];

        if ($fileSize > $this->options->maxFileSize) {
            throw SbomParseException::validationFailed(
                sprintf('File too large: %d bytes (maximum: %d bytes)', $fileSize, $this->options->maxFileSize)
            );
        }

        // Reading no more than the size checked above keeps a file that grows in the meantime under the cap.
        $content = stream_get_contents($handle, $fileSize);
        if ($content === false) {
            throw SbomParseException::validationFailed(sprintf('Could not read file: %s', $filePath));
        }

        return $content;
    }

    /**
     * @return array<string, mixed>
     * @throws SbomParseException
     */
    private function decodeJson(string $json): array
    {
        try {
            $data = json_decode($json, true, self::JSON_MAX_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw SbomParseException::invalidJson($e->getMessage(), $e);
        }

        if (!is_array($data)) {
            throw SbomParseException::validationFailed('Decoded JSON is not an array');
        }

        /** @var array<string, mixed> $data */
        return $data;
    }

    public function isValidSbomJson(string $json): bool
    {
        try {
            $data = json_decode($json, true, self::JSON_MAX_DEPTH, JSON_THROW_ON_ERROR);

            if (!is_array($data)) {
                return false;
            }

            /** @var array<string, mixed> $data */
            return $this->isValidSbomArray($data);
        } catch (\JsonException) {
            return false;
        }
    }

    /**
     * @param array<string, mixed> $data
     */
    public function isValidSbomArray(array $data): bool
    {
        try {
            $this->validateDataStructure($data);
            return true;
        } catch (SbomParseException) {
            return false;
        }
    }

    /**
     * @return string The path with its directory resolved, which is the path to open
     * @throws SbomParseException
     */
    private function resolveSbomPath(string $sbomFilePath): string
    {
        if (!$this->isAbsolutePath($sbomFilePath)) {
            throw SbomParseException::validationFailed('SBOM file path must be absolute');
        }

        if ($this->containsTraversalSegment($sbomFilePath)) {
            throw SbomParseException::validationFailed('Directory traversal not allowed in SBOM path');
        }

        $directory = dirname($sbomFilePath);
        $realDirectory = realpath($directory);
        if ($realDirectory === false) {
            throw SbomParseException::validationFailed('SBOM directory does not exist or is not accessible');
        }

        $fileName = basename($sbomFilePath);
        $expectedRealPath = $realDirectory . DIRECTORY_SEPARATOR . $fileName;

        if (file_exists($sbomFilePath)) {
            $realFilePath = realpath($sbomFilePath);
            if ($realFilePath === false || $realFilePath !== $expectedRealPath) {
                throw SbomParseException::validationFailed('Directory traversal not allowed in SBOM path');
            }
        }

        if ($this->options->allowedBaseDirectories !== []
            && !$this->isWithinAllowedBaseDirectory($expectedRealPath)
        ) {
            throw SbomParseException::validationFailed(
                'SBOM file path is outside the allowed base directories'
            );
        }

        $allowedExtensions = ['.json'];
        $dotPosition = strrpos($sbomFilePath, '.');
        if ($dotPosition === false) {
            throw SbomParseException::validationFailed('SBOM file must have .json extension');
        }
        $extension = strtolower(substr($sbomFilePath, $dotPosition));
        if (!in_array($extension, $allowedExtensions, true)) {
            throw SbomParseException::validationFailed('SBOM file must have .json extension');
        }

        return $expectedRealPath;
    }

    /**
     * Detects absolute paths in a cross-platform way: Unix (`/foo`),
     * Windows drive (`C:\foo`, `C:/foo`), and UNC (`\\server\share`).
     */
    private function isAbsolutePath(string $path): bool
    {
        if ($path === '') {
            return false;
        }

        if ($path[0] === '/') {
            return true;
        }

        if (str_starts_with($path, '\\\\')) {
            return true;
        }

        return preg_match('#^[A-Za-z]:[\\\\/]#', $path) === 1;
    }

    /**
     * Verifies that the resolved SBOM path lives under one of the
     * configured allowed base directories. Each prefix is normalised
     * via realpath() so symlinked or relative entries resolve to a
     * canonical absolute form before the comparison.
     */
    private function isWithinAllowedBaseDirectory(string $resolvedFilePath): bool
    {
        foreach ($this->options->allowedBaseDirectories as $allowed) {
            $realAllowed = realpath($allowed);
            if ($realAllowed === false) {
                continue;
            }

            $needle = rtrim($realAllowed, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
            if (str_starts_with($resolvedFilePath, $needle)) {
                return true;
            }
        }

        return false;
    }

    /**
     * Detects traversal at the path-segment level so legitimate names
     * like `foo..bar.json` or `data..backup/` are not falsely rejected.
     */
    private function containsTraversalSegment(string $path): bool
    {
        // Normalise URL-encoded dots so the segment check sees them too.
        $normalized = preg_replace('/%2e/i', '.', $path) ?? $path;

        $segments = preg_split('#[\\\\/]+#', $normalized);
        if ($segments === false) {
            return false;
        }

        foreach ($segments as $segment) {
            if ($segment === '..') {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $data
     * @throws SbomParseException
     */
    private function validateDataStructure(array $data): void
    {
        if (!array_key_exists('bomFormat', $data)) {
            throw SbomParseException::validationFailed('Missing required field: bomFormat');
        }

        $bomFormat = $data['bomFormat'];
        if (!is_string($bomFormat)) {
            throw SbomParseException::validationFailed('Field bomFormat must be a string');
        }

        if ($bomFormat !== 'CycloneDX') {
            throw SbomParseException::unsupportedFormat($bomFormat);
        }

        if (!array_key_exists('specVersion', $data)) {
            throw SbomParseException::validationFailed('Missing required field: specVersion');
        }

        $specVersion = $data['specVersion'];
        if (!is_string($specVersion)) {
            throw SbomParseException::validationFailed('Field specVersion must be a string');
        }

        $supported = array_filter(self::SUPPORTED_VERSIONS, fn (string $version) => str_starts_with($specVersion, $version)) !== [];

        if (!$supported) {
            throw SbomParseException::unsupportedVersion($specVersion);
        }
    }
}
