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

namespace mteu\SbomParser\Tests\Unit\Parser;

use mteu\SbomParser\Entity\Bom;
use mteu\SbomParser\Entity\CertificateLifecycleState;
use mteu\SbomParser\Entity\CommonCertificateExtensionName;
use mteu\SbomParser\Entity\Component;
use mteu\SbomParser\Entity\CryptoProperties;
use mteu\SbomParser\Entity\Hash;
use mteu\SbomParser\Entity\HashAlgorithm;
use mteu\SbomParser\Entity\IkeV2Authentication;
use mteu\SbomParser\Entity\IkeV2Encryption;
use mteu\SbomParser\Entity\IkeV2Integrity;
use mteu\SbomParser\Entity\IkeV2KeyExchange;
use mteu\SbomParser\Entity\IkeV2PseudorandomFunction;
use mteu\SbomParser\Entity\ProtocolType;
use mteu\SbomParser\Entity\RelatedCryptographicAsset;
use mteu\SbomParser\Entity\RelatedCryptoMaterialState;
use mteu\SbomParser\Entity\RelatedCryptoMaterialType;
use mteu\SbomParser\Entity\SecuredBy;
use mteu\SbomParser\Exception\ParseErrorDetail;
use mteu\SbomParser\Exception\SbomParseException;
use mteu\SbomParser\Parser\CycloneDxParser;
use mteu\SbomParser\Parser\Mapping\EntityEnumConstructors;
use mteu\SbomParser\Parser\Mapping\IkeV2TransformConstructors;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;

/**
 * @author Martin Adler <mteu@mailbox.org>
 * @license GPL-3.0-or-later
 */
#[CoversClass(CycloneDxParser::class)]
#[CoversClass(EntityEnumConstructors::class)]
#[CoversClass(IkeV2TransformConstructors::class)]
final class CryptoPropertiesParsingTest extends TestCase
{
    private const string FINGERPRINT = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';

    #[Test]
    public function algorithmCarriesItsObjectIdentifier(): void
    {
        $crypto = self::cryptoPropertiesOf('1.7', 'algorithm-aes');

        self::assertSame('2.16.840.1.101.3.4.1.46', $crypto->oid);
        self::assertSame(1, $crypto->algorithmProperties?->nistQuantumSecurityLevel);
    }

    #[Test]
    public function certificatePropertiesAreHydratedFromA17Document(): void
    {
        $certificate = self::cryptoPropertiesOf('1.7', 'certificate-example')->certificateProperties;

        self::assertNotNull($certificate);
        self::assertSame('04:7e:1f:2a', $certificate->serialNumber);
        self::assertSame('CN = example.org', $certificate->subjectName);
        self::assertSame('CN = Example Issuing CA', $certificate->issuerName);
        self::assertSame('2026-01-01T00:00:00+00:00', $certificate->notValidBefore?->format(\DATE_ATOM));
        self::assertSame('2027-01-01T00:00:00+00:00', $certificate->notValidAfter?->format(\DATE_ATOM));
        self::assertSame('X.509', $certificate->certificateFormat);
        self::assertSame('crt', $certificate->certificateFileExtension);
        self::assertEquals(new Hash(HashAlgorithm::SHA256, self::FINGERPRINT), $certificate->fingerprint);
        self::assertSame('2025-12-31T12:00:00+00:00', $certificate->creationDate?->format(\DATE_ATOM));
        self::assertSame('2026-01-01T00:00:00+00:00', $certificate->activationDate?->format(\DATE_ATOM));
        self::assertNull($certificate->revocationDate);
        self::assertEquals(
            [new RelatedCryptographicAsset(type: 'publicKey', ref: 'key-public'), new RelatedCryptographicAsset(type: 'algorithm', ref: 'algorithm-rsa')],
            $certificate->relatedCryptographicAssets,
        );
    }

    #[Test]
    public function certificateStateKeepsBothThePredefinedAndTheCustomChoice(): void
    {
        $states = self::cryptoPropertiesOf('1.7', 'certificate-example')->certificateProperties->certificateState ?? [];

        self::assertCount(2, $states);

        self::assertSame(CertificateLifecycleState::ACTIVE, $states[0]->state);
        self::assertNull($states[0]->name);
        self::assertSame('Issued for the production web server', $states[0]->reason);

        self::assertNull($states[1]->state);
        self::assertSame('pending-renewal', $states[1]->name);
        self::assertSame('Renewal has been requested', $states[1]->description);
        self::assertSame('Expires within 30 days', $states[1]->reason);
    }

    #[Test]
    public function certificateExtensionsKeepBothTheCommonAndTheCustomChoice(): void
    {
        $extensions = self::cryptoPropertiesOf('1.7', 'certificate-example')->certificateProperties->certificateExtensions ?? [];

        self::assertCount(2, $extensions);

        self::assertSame(CommonCertificateExtensionName::KEY_USAGE, $extensions[0]->commonExtensionName);
        self::assertSame('digitalSignature, keyEncipherment', $extensions[0]->commonExtensionValue);
        self::assertNull($extensions[0]->customExtensionName);

        self::assertNull($extensions[1]->commonExtensionName);
        self::assertSame('1.3.6.1.4.1.11129.2.4.2', $extensions[1]->customExtensionName);
        self::assertSame('embedded SCT list', $extensions[1]->customExtensionValue);
    }

    #[Test]
    public function certificatePropertiesKeepTheReferencesThat17Deprecates(): void
    {
        $certificate = self::cryptoPropertiesOf('1.6', 'certificate-example')->certificateProperties;

        self::assertNotNull($certificate);
        self::assertSame('algorithm-rsa', $certificate->signatureAlgorithmRef);
        self::assertSame('key-public', $certificate->subjectPublicKeyRef);
        self::assertSame('crt', $certificate->certificateExtension);
        self::assertNull($certificate->serialNumber);
    }

    #[Test]
    public function relatedCryptoMaterialPropertiesAreHydratedFromA17Document(): void
    {
        $material = self::cryptoPropertiesOf('1.7', 'key-public')->relatedCryptoMaterialProperties;

        self::assertNotNull($material);
        self::assertSame(RelatedCryptoMaterialType::PUBLIC_KEY, $material->type);
        self::assertSame('2e9ef09e-dfac-4526-96b4-d02f31af1b22', $material->id);
        self::assertSame(RelatedCryptoMaterialState::ACTIVE, $material->state);
        self::assertSame('2025-12-31T12:00:00+00:00', $material->creationDate?->format(\DATE_ATOM));
        self::assertSame('2026-06-01T08:30:00+02:00', $material->updateDate?->format(\DATE_ATOM));
        self::assertSame('2027-01-01T00:00:00+00:00', $material->expirationDate?->format(\DATE_ATOM));
        self::assertSame(2048, $material->size);
        self::assertSame('PEM', $material->format);
        self::assertNull($material->value);
        self::assertEquals(new SecuredBy(mechanism: 'HSM', algorithmRef: 'algorithm-aes'), $material->securedBy);
        self::assertEquals(new Hash(HashAlgorithm::SHA256, self::FINGERPRINT), $material->fingerprint);
        self::assertEquals([new RelatedCryptographicAsset(type: 'algorithm', ref: 'algorithm-rsa')], $material->relatedCryptographicAssets);
    }

    #[Test]
    public function relatedCryptoMaterialPropertiesKeepTheAlgorithmReferenceThat17Deprecates(): void
    {
        $material = self::cryptoPropertiesOf('1.6', 'key-public')->relatedCryptoMaterialProperties;

        self::assertNotNull($material);
        self::assertSame('algorithm-rsa', $material->algorithmRef);
        self::assertEquals(new SecuredBy(mechanism: 'Software', algorithmRef: 'algorithm-aes'), $material->securedBy);
    }

    #[Test]
    public function protocolPropertiesHydrateCipherSuites(): void
    {
        $protocol = self::cryptoPropertiesOf('1.7', 'protocol-tls')->protocolProperties;

        self::assertNotNull($protocol);
        self::assertSame(ProtocolType::TLS, $protocol->type);
        self::assertSame('1.3', $protocol->version);
        self::assertNull($protocol->ikev2TransformTypes);

        $cipherSuites = $protocol->cipherSuites ?? [];
        self::assertCount(1, $cipherSuites);
        self::assertSame('TLS_AES_256_GCM_SHA384', $cipherSuites[0]->name);
        self::assertSame(['algorithm-aes'], $cipherSuites[0]->algorithms);
        self::assertSame(['0x13', '0x02'], $cipherSuites[0]->identifiers);
        self::assertSame(['x25519', 'secp256r1'], $cipherSuites[0]->tlsGroups);
        self::assertSame(['rsa_pss_rsae_sha256'], $cipherSuites[0]->tlsSignatureSchemes);
        self::assertEquals([new RelatedCryptographicAsset(type: 'certificate', ref: 'certificate-example')], $protocol->relatedCryptographicAssets);
    }

    #[Test]
    public function ikeV2TransformObjectsAreHydratedFromA17Document(): void
    {
        $transforms = self::cryptoPropertiesOf('1.7', 'protocol-ikev2')->protocolProperties?->ikev2TransformTypes;

        self::assertNotNull($transforms);
        self::assertEquals([new IkeV2Encryption(name: 'ENCR_AES_GCM_16', keyLength: 256, algorithm: 'algorithm-aes')], $transforms->encr);
        self::assertEquals([new IkeV2PseudorandomFunction(name: 'PRF_HMAC_SHA2_256')], $transforms->prf);
        self::assertEquals([new IkeV2Integrity(name: 'AUTH_HMAC_SHA2_256_128')], $transforms->integ);
        self::assertEquals([new IkeV2KeyExchange(group: 19, algorithm: 'algorithm-ecdh')], $transforms->ke);
        self::assertFalse($transforms->esn);
        self::assertEquals([new IkeV2Authentication(name: 'RSA_DIGITAL_SIGNATURE', algorithm: 'algorithm-rsa')], $transforms->auth);
    }

    #[Test]
    public function deprecatedIkeV2ReferencesOfA16DocumentBecomeTheAlgorithmOfEachTransform(): void
    {
        $protocol = self::cryptoPropertiesOf('1.6', 'protocol-ikev2')->protocolProperties;
        self::assertNotNull($protocol);

        $transforms = $protocol->ikev2TransformTypes;
        self::assertNotNull($transforms);
        self::assertEquals([new IkeV2Encryption(algorithm: 'algorithm-aes')], $transforms->encr);
        self::assertEquals([new IkeV2PseudorandomFunction(algorithm: 'algorithm-prf')], $transforms->prf);
        self::assertEquals([new IkeV2Integrity(algorithm: 'algorithm-integ')], $transforms->integ);
        self::assertEquals([new IkeV2KeyExchange(algorithm: 'algorithm-ecdh')], $transforms->ke);
        self::assertTrue($transforms->esn);
        self::assertEquals([new IkeV2Authentication(algorithm: 'algorithm-rsa')], $transforms->auth);
        self::assertSame(['algorithm-aes', 'algorithm-ecdh', 'algorithm-rsa'], $protocol->cryptoRefArray);
    }

    #[Test]
    public function deprecatedIkeV2ReferencesOfA17DocumentBecomeTheAlgorithmOfEachTransform(): void
    {
        $transforms = self::cryptoPropertiesOf('1.7', 'protocol-ikev2-deprecated')->protocolProperties?->ikev2TransformTypes;

        self::assertNotNull($transforms);
        self::assertEquals([new IkeV2Encryption(algorithm: 'algorithm-aes')], $transforms->encr);
        self::assertEquals([new IkeV2KeyExchange(algorithm: 'algorithm-ecdh')], $transforms->ke);
        self::assertNull($transforms->prf);
    }

    /**
     * @return iterable<string, array{array<string, mixed>, string, string}>
     */
    public static function invalidCryptoPropertiesProvider(): iterable
    {
        yield 'unknown protocol type' => [
            ['assetType' => 'protocol', 'protocolProperties' => ['type' => 'carrier-pigeon']],
            'components.0.cryptoProperties.protocolProperties.type',
            "Value 'carrier-pigeon' does not match any of 'tls', ",
        ];
        yield 'unknown related crypto material state' => [
            ['assetType' => 'related-crypto-material', 'relatedCryptoMaterialProperties' => ['state' => 'misplaced']],
            'components.0.cryptoProperties.relatedCryptoMaterialProperties.state',
            "Value 'misplaced' does not match any of 'pre-activation', ",
        ];
        yield 'unknown certificate lifecycle state' => [
            ['assetType' => 'certificate', 'certificateProperties' => ['certificateState' => [['state' => 'compromised']]]],
            'components.0.cryptoProperties.certificateProperties.certificateState.0.state',
            "Value 'compromised' does not match any of 'pre-activation', ",
        ];
        yield 'IKEv2 transform reference that is not a string' => [
            ['assetType' => 'protocol', 'protocolProperties' => ['ikev2TransformTypes' => ['encr' => [42]]]],
            'components.0.cryptoProperties.protocolProperties.ikev2TransformTypes.encr.0',
            'Value 42 does not match ',
        ];
    }

    /**
     * @param array<string, mixed> $cryptoProperties
     * @param non-empty-string $expectedMessageStart
     */
    #[Test]
    #[DataProvider('invalidCryptoPropertiesProvider')]
    public function invalidCryptoPropertiesFailTheParseAtTheirPath(array $cryptoProperties, string $expectedPath, string $expectedMessageStart): void
    {
        try {
            (new CycloneDxParser())->parseFromArray([
                'bomFormat' => 'CycloneDX',
                'specVersion' => '1.7',
                'components' => [[
                    'type' => 'cryptographic-asset',
                    'name' => 'asset',
                    'cryptoProperties' => $cryptoProperties,
                ]],
            ]);
        } catch (SbomParseException $exception) {
            self::assertSame([$expectedPath], array_map(static fn (ParseErrorDetail $detail): string => $detail->path, $exception->details));
            self::assertStringStartsWith($expectedMessageStart, $exception->details[0]->message);

            return;
        }

        self::fail('Expected the parse to fail.');
    }

    private static function cryptoPropertiesOf(string $specVersion, string $bomRef): CryptoProperties
    {
        $fixture = (string)realpath(sprintf('%s/../../Fixtures/sbom/cbom-%s.json', __DIR__, $specVersion));
        $bom = (new CycloneDxParser())->parseFromFile($fixture);
        $component = self::findComponentByBomRef($bom, $bomRef);

        self::assertNotNull($component->cryptoProperties, sprintf('%s has no cryptoProperties.', $bomRef));

        return $component->cryptoProperties;
    }

    private static function findComponentByBomRef(Bom $bom, string $bomRef): Component
    {
        foreach ($bom->getAllComponents() as $component) {
            if ($component->bomRef === $bomRef) {
                return $component;
            }
        }

        self::fail(sprintf('The fixture has no component %s.', $bomRef));
    }
}
