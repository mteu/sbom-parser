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

namespace mteu\SbomParser\Entity;

/**
 * IkeV2TransformTypes entity based on CycloneDX 1.7 specification.
 *
 * A 1.6 document lists each transform as a bare reference to an algorithm
 * component. The parser maps such a reference onto the `algorithm` of the
 * transform object 1.7 uses, so both versions read the same way.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 * @codeCoverageIgnore
 */
final readonly class IkeV2TransformTypes
{
    public function __construct(
        /** @var list<IkeV2Encryption>|null */
        public ?array $encr = null,
        /** @var list<IkeV2PseudorandomFunction>|null */
        public ?array $prf = null,
        /** @var list<IkeV2Integrity>|null */
        public ?array $integ = null,
        /** @var list<IkeV2KeyExchange>|null */
        public ?array $ke = null,
        public ?bool $esn = null,
        /** @var list<IkeV2Authentication>|null */
        public ?array $auth = null,
    ) {
    }
}
