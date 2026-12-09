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
 * RelatedCryptoMaterialType enum based on CycloneDX 1.7 specification.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
enum RelatedCryptoMaterialType: string
{
    case PRIVATE_KEY = 'private-key';
    case PUBLIC_KEY = 'public-key';
    case SECRET_KEY = 'secret-key';
    case KEY = 'key';
    case CIPHERTEXT = 'ciphertext';
    case SIGNATURE = 'signature';
    case DIGEST = 'digest';
    case INITIALIZATION_VECTOR = 'initialization-vector';
    case NONCE = 'nonce';
    case SEED = 'seed';
    case SALT = 'salt';
    case SHARED_SECRET = 'shared-secret';
    case TAG = 'tag';
    case ADDITIONAL_DATA = 'additional-data';
    case PASSWORD = 'password';
    case CREDENTIAL = 'credential';
    case TOKEN = 'token';
    case OTHER = 'other';
    case UNKNOWN = 'unknown';
}
