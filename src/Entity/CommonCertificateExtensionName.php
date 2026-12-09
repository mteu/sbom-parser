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
 * CommonCertificateExtensionName enum based on CycloneDX 1.7 specification.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
enum CommonCertificateExtensionName: string
{
    case BASIC_CONSTRAINTS = 'basicConstraints';
    case KEY_USAGE = 'keyUsage';
    case EXTENDED_KEY_USAGE = 'extendedKeyUsage';
    case SUBJECT_ALTERNATIVE_NAME = 'subjectAlternativeName';
    case AUTHORITY_KEY_IDENTIFIER = 'authorityKeyIdentifier';
    case SUBJECT_KEY_IDENTIFIER = 'subjectKeyIdentifier';
    case AUTHORITY_INFORMATION_ACCESS = 'authorityInformationAccess';
    case CERTIFICATE_POLICIES = 'certificatePolicies';
    case CRL_DISTRIBUTION_POINTS = 'crlDistributionPoints';
    case SIGNED_CERTIFICATE_TIMESTAMP = 'signedCertificateTimestamp';
}
