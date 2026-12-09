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
 * ProtocolType enum based on CycloneDX 1.7 specification.
 *
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
enum ProtocolType: string
{
    case TLS = 'tls';
    case SSH = 'ssh';
    case IPSEC = 'ipsec';
    case IKE = 'ike';
    case SSTP = 'sstp';
    case WPA = 'wpa';
    case DTLS = 'dtls';
    case QUIC = 'quic';
    case EAP_AKA = 'eap-aka';
    case EAP_AKA_PRIME = 'eap-aka-prime';
    case PRINS = 'prins';
    case FIVE_G_AKA = '5g-aka';
    case OTHER = 'other';
    case UNKNOWN = 'unknown';
}
