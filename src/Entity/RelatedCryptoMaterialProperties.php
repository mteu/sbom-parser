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
 * RelatedCryptoMaterialProperties entity based on CycloneDX 1.7 specification.
 *
 * `$value` can hold the key or secret itself, as the producer of the
 * document wrote it. Treat it as sensitive.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 * @codeCoverageIgnore
 */
final readonly class RelatedCryptoMaterialProperties
{
    public function __construct(
        public ?RelatedCryptoMaterialType $type = null,
        public ?string $id = null,
        public ?RelatedCryptoMaterialState $state = null,
        public ?string $algorithmRef = null,
        public ?\DateTimeImmutable $creationDate = null,
        public ?\DateTimeImmutable $activationDate = null,
        public ?\DateTimeImmutable $updateDate = null,
        public ?\DateTimeImmutable $expirationDate = null,
        public ?string $value = null,
        public ?int $size = null,
        public ?string $format = null,
        public ?SecuredBy $securedBy = null,
        public ?Hash $fingerprint = null,
        /** @var list<RelatedCryptographicAsset>|null */
        public ?array $relatedCryptographicAssets = null,
    ) {
    }
}
