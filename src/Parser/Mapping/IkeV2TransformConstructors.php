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

namespace mteu\SbomParser\Parser\Mapping;

use mteu\SbomParser\Entity\IkeV2Authentication;
use mteu\SbomParser\Entity\IkeV2Encryption;
use mteu\SbomParser\Entity\IkeV2Integrity;
use mteu\SbomParser\Entity\IkeV2KeyExchange;
use mteu\SbomParser\Entity\IkeV2PseudorandomFunction;

/**
 * CycloneDX 1.6 lists each IKEv2 transform as a bare reference to an
 * algorithm component. 1.7 lists transform objects and keeps the bare
 * reference as a deprecated alternative. A bare reference becomes the
 * `algorithm` of the object, so a consumer reads one shape in both versions.
 *
 * Registering a constructor disables the native one in Valinor, so each
 * class is listed as well to keep mapping the object form.
 *
 * @internal
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
final readonly class IkeV2TransformConstructors
{
    /**
     * @return list<class-string|pure-callable(string): object>
     */
    public function list(): array
    {
        return [
            IkeV2Encryption::class,
            static fn (string $deprecatedAlgorithmRef): IkeV2Encryption => new IkeV2Encryption(algorithm: $deprecatedAlgorithmRef),
            IkeV2PseudorandomFunction::class,
            static fn (string $deprecatedAlgorithmRef): IkeV2PseudorandomFunction => new IkeV2PseudorandomFunction(algorithm: $deprecatedAlgorithmRef),
            IkeV2Integrity::class,
            static fn (string $deprecatedAlgorithmRef): IkeV2Integrity => new IkeV2Integrity(algorithm: $deprecatedAlgorithmRef),
            IkeV2KeyExchange::class,
            static fn (string $deprecatedAlgorithmRef): IkeV2KeyExchange => new IkeV2KeyExchange(algorithm: $deprecatedAlgorithmRef),
            IkeV2Authentication::class,
            static fn (string $deprecatedAlgorithmRef): IkeV2Authentication => new IkeV2Authentication(algorithm: $deprecatedAlgorithmRef),
        ];
    }
}
