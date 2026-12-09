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
 * CertificateProperties entity based on CycloneDX 1.7 specification.
 *
 * The 1.7 specification deprecates `signatureAlgorithmRef`,
 * `subjectPublicKeyRef` and `certificateExtension` in favour of
 * `relatedCryptographicAssets` and `certificateFileExtension`. Both forms
 * are kept, because a 1.6 document only has the deprecated ones.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 * @codeCoverageIgnore
 */
final readonly class CertificateProperties
{
    public function __construct(
        public ?string $serialNumber = null,
        public ?string $subjectName = null,
        public ?string $issuerName = null,
        public ?\DateTimeImmutable $notValidBefore = null,
        public ?\DateTimeImmutable $notValidAfter = null,
        public ?string $signatureAlgorithmRef = null,
        public ?string $subjectPublicKeyRef = null,
        public ?string $certificateFormat = null,
        public ?string $certificateExtension = null,
        public ?string $certificateFileExtension = null,
        public ?Hash $fingerprint = null,
        /** @var list<CertificateState>|null */
        public ?array $certificateState = null,
        public ?\DateTimeImmutable $creationDate = null,
        public ?\DateTimeImmutable $activationDate = null,
        public ?\DateTimeImmutable $deactivationDate = null,
        public ?\DateTimeImmutable $revocationDate = null,
        public ?\DateTimeImmutable $destructionDate = null,
        /** @var list<CertificateExtension>|null */
        public ?array $certificateExtensions = null,
        /** @var list<RelatedCryptographicAsset>|null */
        public ?array $relatedCryptographicAssets = null,
    ) {
    }
}
